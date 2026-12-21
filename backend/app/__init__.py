"""Flask application factory for CYBERGRID."""

from __future__ import annotations

from pathlib import Path
from flask import Flask, jsonify
from flask_cors import CORS
from werkzeug.exceptions import RequestEntityTooLarge

from config import Config
from app.analysis.parser import LogParseError, parse_log_file
from app.core.store import store
from app.routes.analysis import analysis_bp
from app.routes.health import health_bp
from app.routes.pdc import pdc_bp
from app.routes.phase3 import phase3_bp
from app.routes.ml import ml_bp
from app.utils.sample_generator import ensure_default_samples, write_sample_csv


def _bootstrap_sample_datasets(datasets_dir: str) -> None:
    """Generate (if missing) and register built-in synthetic sample & benchmark logs."""
    sample_paths = ensure_default_samples(datasets_dir)
    bench_20k_path = Path(datasets_dir) / "benchmark_auth_logs_20k.csv"
    if not bench_20k_path.exists():
        write_sample_csv(bench_20k_path, total_normal=20000, seed=462)

    sample_defs = [
        ("SAMPLE-CSV-01", sample_paths["csv"], "csv"),
        ("SAMPLE-TXT-01", sample_paths["txt"], "txt"),
        ("BENCH-CSV-20K", bench_20k_path, "csv"),
    ]
    for dataset_id, path, fmt in sample_defs:
        file_path = Path(path)
        if not file_path.exists():
            continue
        try:
            _, preview_meta = parse_log_file(file_path)
        except LogParseError:
            preview_meta = {}
        store.register_dataset(
            dataset_id=dataset_id,
            filename=file_path.name,
            file_path=file_path,
            size_bytes=file_path.stat().st_size,
            file_format=fmt,
            is_sample=True,
            preview_stats=preview_meta,
        )


def create_app(config_object: type[Config] = Config) -> Flask:
    """Create and configure the CYBERGRID Flask application."""
    app = Flask(__name__)
    app.config.from_object(config_object)

    CORS(
        app,
        resources={r"/api/*": {"origins": app.config["CORS_ORIGINS"]}},
    )

    app.register_blueprint(health_bp)
    app.register_blueprint(analysis_bp)
    app.register_blueprint(pdc_bp)
    app.register_blueprint(phase3_bp)
    app.register_blueprint(ml_bp)

    @app.errorhandler(RequestEntityTooLarge)
    def handle_file_too_large(_err):
        max_mb = round(app.config["MAX_CONTENT_LENGTH"] / (1024 * 1024), 1)
        return jsonify({"error": f"Uploaded file exceeds the {max_mb} MB limit."}), 413

    @app.errorhandler(404)
    def handle_not_found(_err):
        return jsonify({"error": "Endpoint not found."}), 404

    @app.errorhandler(500)
    def handle_internal_error(_err):
        return jsonify({"error": "Internal server error."}), 500

    # Bind disk persistence when not in testing mode so completed runs survive restarts
    if not app.config.get("TESTING") and app.config.get("STORE_PERSIST_PATH"):
        store.configure_persistence(app.config["STORE_PERSIST_PATH"])

    # Register synthetic sample logs so users can test immediately.
    _bootstrap_sample_datasets(app.config["DATASETS_FOLDER"])

    return app
