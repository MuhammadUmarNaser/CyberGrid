"""Health and system capability API endpoints."""

from __future__ import annotations

import os
import platform
from flask import Blueprint, current_app, jsonify

from app.mpi.mpi_runner import check_mpi_availability

health_bp = Blueprint("health", __name__, url_prefix="/api")


@health_bp.get("/health")
def health_check():
    """Return service health status and runtime info."""
    return jsonify(
        {
            "status": "ok",
            "service": current_app.config["APP_NAME"],
            "version": current_app.config["APP_VERSION"],
            "phase": current_app.config["PHASE"],
            "python_version": platform.python_version(),
        }
    )


@health_bp.get("/system/info")
def system_info():
    """Expose host capabilities, available PDC engines, MPI status, and default rules."""
    mpi_status = check_mpi_availability()

    return jsonify(
        {
            "app_name": current_app.config["APP_NAME"],
            "phase": current_app.config["PHASE"],
            "python_version": platform.python_version(),
            "platform": platform.system(),
            "cpu_count": os.cpu_count() or 1,
            "default_rules": current_app.config["DEFAULT_RULES"],
            "allowed_extensions": sorted(current_app.config["ALLOWED_EXTENSIONS"]),
            "max_upload_mb": round(current_app.config["MAX_CONTENT_LENGTH"] / (1024 * 1024), 1),
            "mpi_status": mpi_status,
            "engines": [
                {
                    "id": "sequential",
                    "name": "Sequential Baseline",
                    "status": "ACTIVE",
                    "phase": 1,
                    "description": "Single-process deterministic parser and rule-based engine.",
                },
                {
                    "id": "multiprocessing",
                    "name": "Python Multiprocessing",
                    "status": "ACTIVE",
                    "phase": 2,
                    "description": "Data-parallel IP-grouped chunk execution using ProcessPoolExecutor.",
                },
                {
                    "id": "socket_rpc",
                    "name": "TCP Socket RPC",
                    "status": "ACTIVE",
                    "phase": 2,
                    "description": "Independent distributed worker processes over length-prefixed JSON-RPC.",
                },
                {
                    "id": "mpi",
                    "name": "MPI (mpi4py)",
                    "status": "ACTIVE" if mpi_status["available"] else "UNAVAILABLE",
                    "phase": 2,
                    "description": (
                        f"Rank-based scatter, gather, reduce, barrier ({mpi_status['mpi4py_version']})."
                        if mpi_status["available"]
                        else (mpi_status["error"] or "MPI runtime unavailable.")
                    ),
                },
            ],
        }
    )
