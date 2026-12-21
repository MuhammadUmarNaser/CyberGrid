"""Machine-learning analysis endpoints for CyberGrid 2.0."""
from flask import Blueprint, jsonify, request
from app.core.store import store
from app.analysis.parser import parse_log_file, LogParseError
from app.ml.models import run_hybrid_ml

ml_bp = Blueprint("ml", __name__, url_prefix="/api/ml")

@ml_bp.get("/status")
def ml_status():
    return jsonify({
        "available": True,
        "version": "cybergrid-hybrid-ml-1.0",
        "algorithms": [
            {"name":"Isolation Forest","kind":"unsupervised"},
            {"name":"Local Outlier Factor","kind":"unsupervised"},
            {"name":"Random Forest","kind":"supervised_demo"},
        ],
        "note":"Random Forest uses reproducible synthetic feature profiles; anomaly detectors are fitted to the selected dataset."
    })

@ml_bp.post("/analyze")
def ml_analyze():
    payload = request.get_json(silent=True) or {}
    dataset_id = payload.get("dataset_id")
    if not dataset_id:
        return jsonify({"error":"Missing required field 'dataset_id'."}), 400
    dataset = store.get_dataset(dataset_id)
    if not dataset:
        return jsonify({"error":f"Dataset '{dataset_id}' not found."}), 404
    try:
        df, parse_meta = parse_log_file(dataset["file_path"])
        result = run_hybrid_ml(df, contamination=payload.get("contamination", 0.08))
        result.update({
            "dataset_id": dataset_id,
            "dataset_name": dataset.get("filename"),
            "parsed_records": int(parse_meta.get("parsed_records", len(df))),
            "source": "uploaded_or_bundled_dataset",
        })
        return jsonify({"ml_analysis": result})
    except (LogParseError, ValueError) as exc:
        return jsonify({"error":str(exc)}), 400
    except Exception as exc:
        return jsonify({"error":f"ML analysis failed: {exc}"}), 500
