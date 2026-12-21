"""Phase 3 REST API routes: Dashboard Summary, Threat Intelligence, Reports, Settings."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import json
import time
import zipfile
from flask import Blueprint, Response, current_app, jsonify, request

from app.analysis.rules import SEVERITY_ORDER, sanitize_rule_config
from app.core.coordinator import coordinator
from app.core.store import store
from app.mpi.mpi_runner import check_mpi_availability

phase3_bp = Blueprint("phase3", __name__, url_prefix="/api")

VALID_MODES = {"sequential", "multiprocessing", "distributed", "mpi"}
VALID_SORT_FIELDS = {"severity", "event_count", "timestamp", "source_ip", "event_type"}


def _build_report_object(analysis: dict) -> dict:
    """Assemble a complete structured report directly from real analysis results."""
    t_build_start = time.perf_counter()
    perf = analysis["performance"]
    summary = analysis["summary"]
    ds_summary = analysis.get("dataset_summary", {})
    report = {
        "report_id": f"RPT-{analysis['analysis_id']}",
        "analysis_id": analysis["analysis_id"],
        "report_generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "dataset_id": analysis["dataset_id"],
            "filename": analysis["filename"],
            "file_format": analysis["file_format"],
            "event_timestamp_min": ds_summary.get("date_range_start"),
            "event_timestamp_max": ds_summary.get("date_range_end"),
            "summary": ds_summary,
        },
        "execution": {
            "mode": analysis["mode"],
            "detection_method": analysis.get("detection_method", "rule-based"),
            "workers_used": analysis["workers_used"],
            "worker_unit": analysis.get("worker_unit", "workers"),
            "executed_at": analysis["executed_at"],
            "file_read_ms": perf.get("file_read_ms", 0.0),
            "parse_ms": perf.get("parse_ms", 0.0),
            "normalize_ms": perf.get("normalize_ms", 0.0),
            "parse_time_ms": perf.get("parse_time_ms", 0.0),
            "chunk_time_ms": perf.get("chunk_time_ms", 0.0),
            "process_startup_ms": perf.get("process_startup_ms", 0.0),
            "worker_execution_ms": perf.get("worker_execution_ms", 0.0),
            "ipc_overhead_ms": perf.get("ipc_overhead_ms", 0.0),
            "aggregate_time_ms": perf.get("aggregate_time_ms", 0.0),
            "detection_time_ms": perf.get("detection_time_ms", 0.0),
            "execution_time_sec": perf.get("execution_time_sec", 0.0),
            "execution_time_ms": perf.get("execution_time_ms", 0.0),
            "speedup": perf.get("speedup"),
            "efficiency_pct": perf.get("efficiency_pct"),
            "throughput_rps": perf.get("throughput_rps", 0.0),
            "result_signature": perf.get("result_signature"),
            "rules_applied": analysis.get("rules_applied", {}),
        },
        "threat_summary": {
            "total_records": summary["total_records"],
            "failed_attempts": summary["failed_attempts"],
            "successful_logins": summary["successful_logins"],
            "total_threats": summary["total_threats"],
            "suspicious_ip_count": summary["suspicious_ip_count"],
            "severity_breakdown": summary["severity_breakdown"],
            "threat_event_breakdown": summary["threat_event_breakdown"],
        },
        "workers": analysis.get("workers", []),
        "threats": analysis.get("threats", []),
    }
    report["execution"]["report_generation_ms"] = round(
        (time.perf_counter() - t_build_start) * 1000.0, 3
    )
    return report


def _render_metrics_csv(report: dict) -> str:
    """Render machine-readable key-value CSV of execution & dataset metrics."""
    ex = report["execution"]
    ts = report["threat_summary"]
    ds = report["dataset"]
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["metric", "value"])
    rows = [
        ("report_id", report["report_id"]),
        ("analysis_id", report["analysis_id"]),
        ("report_generated_at_utc", report["report_generated_at"]),
        ("dataset_filename", ds["filename"]),
        ("dataset_format", ds["file_format"]),
        ("dataset_event_timestamp_min", ds.get("event_timestamp_min") or ""),
        ("dataset_event_timestamp_max", ds.get("event_timestamp_max") or ""),
        ("detection_method", "rule-based"),
        ("processing_mode", ex["mode"]),
        ("workers_used", ex["workers_used"]),
        ("worker_unit", ex["worker_unit"]),
        ("total_records_processed", ts["total_records"]),
        ("failed_attempts", ts["failed_attempts"]),
        ("total_threats_detected", ts["total_threats"]),
        ("suspicious_ip_count", ts["suspicious_ip_count"]),
        ("file_read_ms", ex["file_read_ms"]),
        ("parse_ms", ex["parse_ms"]),
        ("normalize_ms", ex["normalize_ms"]),
        ("parse_time_ms", ex["parse_time_ms"]),
        ("chunk_time_ms", ex["chunk_time_ms"]),
        ("process_startup_ms", ex["process_startup_ms"]),
        ("worker_execution_ms", ex["worker_execution_ms"]),
        ("ipc_overhead_ms", ex["ipc_overhead_ms"]),
        ("aggregate_time_ms", ex["aggregate_time_ms"]),
        ("detection_time_ms", ex["detection_time_ms"]),
        ("total_execution_time_ms", ex["execution_time_ms"]),
        ("report_generation_ms", ex["report_generation_ms"]),
        ("speedup", ex["speedup"] if ex["speedup"] is not None else "N/A"),
        ("efficiency_pct", ex["efficiency_pct"] if ex["efficiency_pct"] is not None else "N/A"),
        ("throughput_rps", ex["throughput_rps"]),
        ("result_signature", ex["result_signature"] or ""),
    ]
    writer.writerows(rows)
    return buf.getvalue()


def _render_workers_csv(report: dict) -> str:
    """Render machine-readable CSV of per-worker performance."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "analysis_id",
        "worker_id",
        "status",
        "pid",
        "endpoint",
        "records_processed",
        "threats_detected",
        "processing_ms",
        "bytes_sent",
        "bytes_received",
        "error",
    ])
    for w in report.get("workers", []):
        writer.writerow([
            report["analysis_id"],
            w.get("worker_id", ""),
            w.get("status", ""),
            w.get("pid", ""),
            w.get("endpoint", "") or "",
            w.get("records_processed", 0),
            w.get("threats_detected", 0),
            w.get("processing_ms", 0.0),
            w.get("bytes_sent", 0),
            w.get("bytes_received", 0),
            w.get("error", "") or "",
        ])
    return buf.getvalue()


def _render_threats_csv(report: dict) -> str:
    """Render machine-readable CSV of rule-based threat detections."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "analysis_id",
        "detection_id",
        "severity",
        "event_type",
        "source_ip",
        "event_count",
        "affected_users",
        "services",
        "event_timestamp_start",
        "event_timestamp_end",
        "detection_reason",
    ])
    for t in report.get("threats", []):
        writer.writerow([
            report["analysis_id"],
            t["id"],
            t["severity"],
            t["event_type"],
            t["source_ip"],
            t["event_count"],
            "; ".join(t.get("affected_users", [])),
            "; ".join(t.get("services", [])),
            t["timestamp_start"],
            t["timestamp_end"],
            t["reason"],
        ])
    return buf.getvalue()


def _render_combined_csv(report: dict) -> str:
    """Render combined human- and machine-readable CSV report (default export)."""
    ex = report["execution"]
    ts = report["threat_summary"]
    ds = report["dataset"]
    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow(["CYBERGRID ANALYSIS REPORT"])
    writer.writerow(["Report ID", report["report_id"]])
    writer.writerow(["Analysis ID", report["analysis_id"]])
    writer.writerow(["Report Generated At (UTC)", report["report_generated_at"]])
    writer.writerow(["Dataset Filename", ds["filename"]])
    writer.writerow(["Dataset Format", ds["file_format"]])
    writer.writerow(["Dataset Event Timestamp Min (UTC)", ds.get("event_timestamp_min") or ""])
    writer.writerow(["Dataset Event Timestamp Max (UTC)", ds.get("event_timestamp_max") or ""])
    writer.writerow(["Detection Method", "Rule-based (deterministic, non-ML)"])
    writer.writerow([])

    writer.writerow(["EXECUTION METRICS"])
    writer.writerow(["Processing Mode", ex["mode"]])
    writer.writerow(["Worker/Rank Count", f"{ex['workers_used']} {ex['worker_unit']}"])
    writer.writerow(["Total Records Processed", ts["total_records"]])
    writer.writerow(["Failed/Denied Attempts", ts["failed_attempts"]])
    writer.writerow(["Total Threat Detections", ts["total_threats"]])
    writer.writerow(["Suspicious IPs Flagged", ts["suspicious_ip_count"]])
    writer.writerow(["File Read (ms)", ex["file_read_ms"]])
    writer.writerow(["Parse (ms)", ex["parse_ms"]])
    writer.writerow(["Normalize & Sort (ms)", ex["normalize_ms"]])
    writer.writerow(["Total Parse Time (ms)", ex["parse_time_ms"]])
    writer.writerow(["Chunk & Serialize (ms)", ex["chunk_time_ms"]])
    writer.writerow(["Process Startup (ms)", ex["process_startup_ms"]])
    writer.writerow(["Worker Compute Critical Path (ms)", ex["worker_execution_ms"]])
    writer.writerow(["IPC Overhead (ms)", ex["ipc_overhead_ms"]])
    writer.writerow(["Aggregation (ms)", ex["aggregate_time_ms"]])
    writer.writerow(["Pure Detection Time (ms)", ex["detection_time_ms"]])
    writer.writerow(["Total Execution Time (ms)", ex["execution_time_ms"]])
    writer.writerow(["Speedup vs Sequential", ex["speedup"] if ex["speedup"] is not None else "N/A"])
    writer.writerow(["Efficiency (%)", ex["efficiency_pct"] if ex["efficiency_pct"] is not None else "N/A"])
    writer.writerow(["Throughput (records/sec)", ex["throughput_rps"]])
    writer.writerow(["Result Consistency Signature", ex["result_signature"] or ""])
    writer.writerow([])

    if report["workers"]:
        writer.writerow(["WORKER PERFORMANCE"])
        writer.writerow(["Worker ID", "Status", "PID", "Endpoint", "Records Processed", "Threats Detected", "Duration (ms)", "Error"])
        for w in report["workers"]:
            writer.writerow([
                w.get("worker_id", ""),
                w.get("status", ""),
                w.get("pid", ""),
                w.get("endpoint", "") or "",
                w.get("records_processed", 0),
                w.get("threats_detected", 0),
                w.get("processing_ms", 0.0),
                w.get("error", "") or "",
            ])
        writer.writerow([])

    writer.writerow(["DETECTED SUSPICIOUS RECORDS"])
    writer.writerow([
        "Detection ID",
        "Severity",
        "Event Type",
        "Source IP",
        "Event Count",
        "Affected Users",
        "Services",
        "Event Start Time (UTC)",
        "Event End Time (UTC)",
        "Detection Reason",
    ])
    for t in report["threats"]:
        writer.writerow([
            t["id"],
            t["severity"],
            t["event_type"],
            t["source_ip"],
            t["event_count"],
            "; ".join(t.get("affected_users", [])),
            "; ".join(t.get("services", [])),
            t["timestamp_start"],
            t["timestamp_end"],
            t["reason"],
        ])
    return output.getvalue()


@phase3_bp.get("/dashboard/summary")
def dashboard_summary():
    """Return unified command-center overview metrics from live backend state."""
    overview = store.get_overview_stats()
    lightweight = request.args.get("lightweight", "").lower() == "true"
    if lightweight and overview.get("latest_analysis"):
        latest = overview["latest_analysis"]
        overview["latest_analysis"] = {
            "analysis_id": latest["analysis_id"],
            "filename": latest["filename"],
            "mode": latest["mode"],
            "workers_used": latest["workers_used"],
            "summary": latest["summary"],
            "performance": latest["performance"],
        }
    mpi_status = check_mpi_availability()
    worker_snap = coordinator.snapshot_workers()

    overview["mpi_status"] = mpi_status
    overview["worker_summary"] = worker_snap["summary"]
    overview["engines"] = [
        {"id": "sequential", "name": "Sequential Baseline", "status": "ACTIVE"},
        {"id": "multiprocessing", "name": "Python Multiprocessing", "status": "ACTIVE"},
        {"id": "socket_rpc", "name": "TCP Socket / JSON-RPC", "status": "ACTIVE"},
        {
            "id": "mpi",
            "name": "MPI (mpi4py)",
            "status": "ACTIVE" if mpi_status["available"] else "UNAVAILABLE",
        },
    ]
    return jsonify(overview)


@phase3_bp.get("/threats")
def get_threats():
    """Retrieve, filter, sort, and paginate rule-based threat detections."""
    analysis_id = request.args.get("analysis_id", "").strip()
    if analysis_id:
        analysis = store.get_analysis(analysis_id)
        if not analysis:
            return jsonify({"error": f"Analysis '{analysis_id}' not found."}), 404
    else:
        analysis = store.get_latest_analysis()

    if not analysis:
        return jsonify(
            {
                "analysis_id": None,
                "filename": None,
                "total": 0,
                "filtered_count": 0,
                "page": 1,
                "page_size": 25,
                "total_pages": 0,
                "severity_summary": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
                "category_summary": {},
                "available_runs": store.list_analyses(limit=25),
                "threats": [],
            }
        )

    severity = request.args.get("severity", "").strip().upper()
    event_type = request.args.get("event_type", "").strip().upper()
    ip_filter = request.args.get("ip", "").strip().lower()
    search = request.args.get("search", "").strip().lower()
    sort_by = request.args.get("sort_by", "severity").strip().lower()
    sort_dir = request.args.get("sort_dir", "asc").strip().lower()

    if sort_by not in VALID_SORT_FIELDS:
        sort_by = "severity"
    reverse = sort_dir == "desc"

    try:
        page = max(1, int(request.args.get("page", 1)))
        page_size = max(5, min(100, int(request.args.get("page_size", 25))))
    except ValueError:
        return jsonify({"error": "'page' and 'page_size' must be integers."}), 400

    all_threats = analysis.get("threats", [])
    filtered = []
    for t in all_threats:
        if severity and severity != "ALL" and t["severity"] != severity:
            continue
        if event_type and event_type != "ALL" and t["event_type"] != event_type:
            continue
        if ip_filter and ip_filter not in t["source_ip"].lower():
            continue
        if search:
            blob = " ".join(
                [
                    t["id"],
                    t["source_ip"],
                    t["event_type"],
                    t["reason"],
                    " ".join(t.get("affected_users", [])),
                    " ".join(t.get("services", [])),
                ]
            ).lower()
            if search not in blob:
                continue
        filtered.append(t)

    if sort_by == "severity":
        filtered.sort(
            key=lambda d: (SEVERITY_ORDER.get(d["severity"], 99), -d["event_count"]),
            reverse=reverse,
        )
    elif sort_by == "event_count":
        filtered.sort(key=lambda d: int(d["event_count"]), reverse=reverse)
    elif sort_by == "timestamp":
        filtered.sort(key=lambda d: d["timestamp_start"], reverse=reverse)
    elif sort_by == "source_ip":
        filtered.sort(key=lambda d: d["source_ip"], reverse=reverse)
    elif sort_by == "event_type":
        filtered.sort(key=lambda d: d["event_type"], reverse=reverse)

    total_filtered = len(filtered)
    total_pages = (total_filtered + page_size - 1) // page_size if total_filtered else 0
    start_idx = (page - 1) * page_size
    page_items = filtered[start_idx : start_idx + page_size]

    return jsonify(
        {
            "analysis_id": analysis["analysis_id"],
            "filename": analysis["filename"],
            "mode": analysis["mode"],
            "total": len(all_threats),
            "filtered_count": total_filtered,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
            "severity_summary": analysis["summary"]["severity_breakdown"],
            "category_summary": analysis["summary"]["threat_event_breakdown"],
            "available_runs": store.list_analyses(limit=25),
            "threats": page_items,
        }
    )


@phase3_bp.get("/reports")
def list_reports():
    """List generated report summaries for all completed analysis runs."""
    runs = store.list_analyses(limit=50)
    reports = []
    for run in runs:
        full = store.get_analysis(run["analysis_id"])
        if not full:
            continue
        perf = full["performance"]
        reports.append(
            {
                "report_id": f"RPT-{full['analysis_id']}",
                "analysis_id": full["analysis_id"],
                "filename": full["filename"],
                "file_format": full["file_format"],
                "executed_at": full["executed_at"],
                "mode": full["mode"],
                "workers_used": full["workers_used"],
                "worker_unit": full.get("worker_unit", "workers"),
                "total_records": full["summary"]["total_records"],
                "total_threats": full["summary"]["total_threats"],
                "critical_threats": full["summary"]["severity_breakdown"].get("CRITICAL", 0),
                "execution_time_ms": perf.get("execution_time_ms", 0.0),
                "speedup": perf.get("speedup"),
                "efficiency_pct": perf.get("efficiency_pct"),
                "throughput_rps": perf.get("throughput_rps", 0.0),
            }
        )
    return jsonify({"reports": reports})


@phase3_bp.get("/reports/<analysis_id>")
def get_report_detail(analysis_id: str):
    """Return full structured JSON report for an analysis run."""
    analysis = store.get_analysis(analysis_id)
    if not analysis:
        return jsonify({"error": f"Report for analysis '{analysis_id}' not found."}), 404
    return jsonify({"report": _build_report_object(analysis)})


@phase3_bp.get("/reports/<analysis_id>/export")
def export_report_csv(analysis_id: str):
    """Export machine-readable CSV (`section=metrics|workers|threats|all`) or ZIP (`format=zip`)."""
    analysis = store.get_analysis(analysis_id)
    if not analysis:
        return jsonify({"error": f"Analysis '{analysis_id}' not found."}), 404

    report = _build_report_object(analysis)
    fmt = request.args.get("format", "csv").strip().lower()
    section = request.args.get("section", "all").strip().lower()

    if fmt == "zip":
        return export_report_zip(analysis_id)

    if section == "metrics":
        csv_text = _render_metrics_csv(report)
        filename = f"cybergrid_metrics_{analysis_id}.csv"
    elif section == "workers":
        csv_text = _render_workers_csv(report)
        filename = f"cybergrid_workers_{analysis_id}.csv"
    elif section == "threats":
        csv_text = _render_threats_csv(report)
        filename = f"cybergrid_threats_{analysis_id}.csv"
    else:
        csv_text = _render_combined_csv(report)
        filename = f"cybergrid_report_{analysis_id}.csv"

    return Response(
        csv_text.encode("utf-8"),
        status=200,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@phase3_bp.get("/reports/<analysis_id>/export.zip")
def export_report_zip(analysis_id: str):
    """Package separate machine-readable CSVs + JSON summary into one ZIP archive."""
    analysis = store.get_analysis(analysis_id)
    if not analysis:
        return jsonify({"error": f"Analysis '{analysis_id}' not found."}), 404

    report = _build_report_object(analysis)
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("execution_metrics.csv", _render_metrics_csv(report))
        zf.writestr("worker_performance.csv", _render_workers_csv(report))
        zf.writestr("detected_threats.csv", _render_threats_csv(report))
        zf.writestr("report_summary.json", json.dumps(report, indent=2))

    filename = f"cybergrid_report_{analysis_id}.zip"
    return Response(
        zip_buf.getvalue(),
        status=200,
        mimetype="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@phase3_bp.get("/settings")
def get_settings():
    """Return non-sensitive runtime preferences and application metadata."""
    return jsonify(
        {
            "settings": store.get_settings(),
            "app": {
                "name": current_app.config["APP_NAME"],
                "version": current_app.config["APP_VERSION"],
                "phase": current_app.config["PHASE"],
                "allowed_extensions": sorted(current_app.config["ALLOWED_EXTENSIONS"]),
                "max_upload_mb": round(current_app.config["MAX_CONTENT_LENGTH"] / (1024 * 1024), 1),
            },
            "mpi_status": check_mpi_availability(),
        }
    )


@phase3_bp.put("/settings")
def update_settings():
    """Validate and update runtime default mode, worker count, and rule thresholds."""
    payload = request.get_json(silent=True) or {}
    updates: dict = {}

    if "default_mode" in payload:
        mode = str(payload["default_mode"]).strip().lower()
        if mode not in VALID_MODES:
            return jsonify({"error": f"Invalid default_mode '{mode}'."}), 400
        updates["default_mode"] = mode

    if "default_workers" in payload:
        try:
            workers = int(payload["default_workers"])
        except (TypeError, ValueError):
            return jsonify({"error": "'default_workers' must be an integer."}), 400
        if workers < 1 or workers > 12:
            return jsonify({"error": "'default_workers' must be between 1 and 12."}), 400
        updates["default_workers"] = workers

    if "rules" in payload:
        if not isinstance(payload["rules"], dict):
            return jsonify({"error": "'rules' must be an object."}), 400
        try:
            updates["rules"] = sanitize_rule_config(payload["rules"])
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    saved = store.update_settings(updates)
    return jsonify({"settings": saved})
