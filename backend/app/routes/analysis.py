"""REST API routes for dataset uploads, log analysis, and threat filtering."""

from __future__ import annotations

from pathlib import Path
import uuid

from flask import Blueprint, current_app, jsonify, request
from werkzeug.utils import secure_filename

from app.analysis.parser import LogParseError, parse_log_file
from app.analysis.sequential import analyze_sequential
from app.core.store import store
from app.utils.sample_generator import write_sample_csv, write_sample_txt

analysis_bp = Blueprint("analysis", __name__, url_prefix="/api")


def _allowed_file(filename: str) -> bool:
    """Validate uploaded file has an allowed extension."""
    if "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in current_app.config["ALLOWED_EXTENSIONS"]


@analysis_bp.get("/overview")
def get_overview():
    """Return live overview KPIs, latest analysis, and recent run history."""
    return jsonify(store.get_overview_stats())


@analysis_bp.get("/datasets")
def list_datasets():
    """List pre-loaded sample datasets and user-uploaded log files."""
    return jsonify({"datasets": store.list_datasets()})


@analysis_bp.post("/datasets/upload")
def upload_dataset():
    """Accept a CSV or TXT security log file, validate, parse preview, and store."""
    if "file" not in request.files:
        return jsonify({"error": "No file field provided. Send file as multipart form-data."}), 400

    uploaded = request.files["file"]
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Empty filename. Please choose a CSV or TXT log file."}), 400

    original_name = secure_filename(uploaded.filename)
    if not original_name or not _allowed_file(original_name):
        return (
            jsonify({"error": "Unsupported file type. Only .csv and .txt log files are allowed."}),
            400,
        )

    dataset_id = f"DS-{uuid.uuid4().hex[:8].upper()}"
    ext = original_name.rsplit(".", 1)[1].lower()
    stored_name = f"{dataset_id}_{original_name}"
    upload_dir = Path(current_app.config["UPLOAD_FOLDER"])
    upload_dir.mkdir(parents=True, exist_ok=True)
    save_path = upload_dir / stored_name

    uploaded.save(save_path)

    # Validate file contents immediately with the parser so bad files fail fast.
    try:
        _, preview_meta = parse_log_file(save_path)
    except LogParseError as exc:
        if save_path.exists():
            save_path.unlink(missing_ok=True)
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        if save_path.exists():
            save_path.unlink(missing_ok=True)
        return jsonify({"error": f"Unexpected error parsing uploaded file: {exc}"}), 500

    size_bytes = save_path.stat().st_size
    dataset_record = store.register_dataset(
        dataset_id=dataset_id,
        filename=original_name,
        file_path=save_path,
        size_bytes=size_bytes,
        file_format=ext,
        is_sample=False,
        preview_stats=preview_meta,
    )
    return jsonify({"dataset": dataset_record}), 201


@analysis_bp.post("/datasets/generate-sample")
def generate_sample_dataset():
    """Generate a fresh synthetic CSV or TXT dataset with a requested size."""
    payload = request.get_json(silent=True) or {}
    fmt = str(payload.get("format", "csv")).lower().strip()
    if fmt not in {"csv", "txt"}:
        return jsonify({"error": "Format must be 'csv' or 'txt'."}), 400

    try:
        normal_count = int(payload.get("records", 2400))
    except (TypeError, ValueError):
        return jsonify({"error": "'records' must be an integer."}), 400
    normal_count = max(200, min(25000, normal_count))

    seed = int(payload.get("seed", uuid.uuid4().int % 100000))
    dataset_id = f"DS-{uuid.uuid4().hex[:8].upper()}"
    filename = f"synthetic_{normal_count}_logs.{fmt}"
    upload_dir = Path(current_app.config["UPLOAD_FOLDER"])
    upload_dir.mkdir(parents=True, exist_ok=True)
    save_path = upload_dir / f"{dataset_id}_{filename}"

    if fmt == "csv":
        write_sample_csv(save_path, total_normal=normal_count, seed=seed)
    else:
        write_sample_txt(save_path, total_normal=normal_count, seed=seed)

    _, preview_meta = parse_log_file(save_path)
    dataset_record = store.register_dataset(
        dataset_id=dataset_id,
        filename=filename,
        file_path=save_path,
        size_bytes=save_path.stat().st_size,
        file_format=fmt,
        is_sample=False,
        preview_stats=preview_meta,
    )
    return jsonify({"dataset": dataset_record}), 201


@analysis_bp.post("/analyze")
def run_analysis():
    """Execute sequential log analysis on a registered dataset."""
    payload = request.get_json(silent=True) or {}
    dataset_id = payload.get("dataset_id")
    if not dataset_id:
        return jsonify({"error": "Missing required field 'dataset_id'."}), 400

    dataset = store.get_dataset(dataset_id)
    if not dataset:
        return jsonify({"error": f"Dataset '{dataset_id}' not found."}), 404

    mode = str(payload.get("mode", "sequential")).lower().strip()
    if mode != "sequential":
        return (
            jsonify(
                {
                    "error": (
                        f"Execution mode '{mode}' is scheduled for Phase 2. "
                        "Use mode='sequential' in Phase 1."
                    )
                }
            ),
            400,
        )

    rules = payload.get("rules")
    if rules is not None and not isinstance(rules, dict):
        return jsonify({"error": "'rules' must be an object of threshold settings."}), 400

    try:
        result = analyze_sequential(
            file_path=dataset["file_path"],
            dataset_meta=dataset,
            rule_config=rules,
        )
    except LogParseError as exc:
        return jsonify({"error": str(exc)}), 400
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Analysis failed: {exc}"}), 500

    store.save_analysis(result)
    return jsonify({"analysis": result}), 200


@analysis_bp.get("/analyses")
def list_analyses():
    """List summaries of recent analysis runs."""
    return jsonify({"analyses": store.list_analyses(limit=25)})


@analysis_bp.get("/analyses/latest")
def get_latest_analysis():
    """Return the most recent completed analysis run, or null if none yet."""
    return jsonify({"analysis": store.get_latest_analysis()})


@analysis_bp.get("/analyses/<analysis_id>")
def get_analysis_detail(analysis_id: str):
    """Return a full completed analysis run by ID."""
    result = store.get_analysis(analysis_id)
    if not result:
        return (
            jsonify(
                {
                    "error": f"Analysis '{analysis_id}' not found.",
                    "code": "ANALYSIS_NOT_FOUND",
                    "analysis_id": analysis_id,
                }
            ),
            404,
        )
    return jsonify({"analysis": result})


@analysis_bp.get("/analyses/<analysis_id>/threats")
def filter_threats(analysis_id: str):
    """Filter detected threats by severity, IP address, event type, or search text."""
    result = store.get_analysis(analysis_id)
    if not result:
        return (
            jsonify(
                {
                    "error": f"Analysis '{analysis_id}' not found.",
                    "code": "ANALYSIS_NOT_FOUND",
                    "analysis_id": analysis_id,
                }
            ),
            404,
        )

    severity = request.args.get("severity", "").strip().upper()
    ip_filter = request.args.get("ip", "").strip().lower()
    event_type = request.args.get("event_type", "").strip().upper()
    search = request.args.get("search", "").strip().lower()

    threats = result["threats"]
    filtered = []
    for threat in threats:
        if severity and severity != "ALL" and threat["severity"] != severity:
            continue
        if event_type and event_type != "ALL" and threat["event_type"] != event_type:
            continue
        if ip_filter and ip_filter not in threat["source_ip"].lower():
            continue
        if search:
            haystack = " ".join(
                [
                    threat["id"],
                    threat["source_ip"],
                    threat["event_type"],
                    threat["reason"],
                    " ".join(threat.get("affected_users", [])),
                ]
            ).lower()
            if search not in haystack:
                continue
        filtered.append(threat)

    return jsonify(
        {
            "analysis_id": analysis_id,
            "total": len(threats),
            "filtered_count": len(filtered),
            "threats": filtered,
        }
    )
