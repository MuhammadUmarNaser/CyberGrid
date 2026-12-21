"""Centralized configuration for the CYBERGRID backend.

All tunable limits and default rule-based detection thresholds live here
so Flask routes and analysis modules stay decoupled from hardcoded constants.
"""

from pathlib import Path
import os

BASE_DIR = Path(__file__).resolve().parent
DATASETS_DIR = BASE_DIR / "datasets"
UPLOADS_DIR = DATASETS_DIR / "uploads"

# Ensure runtime directories exist without failing on read-only checks.
DATASETS_DIR.mkdir(parents=True, exist_ok=True)
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)


class Config:
    """Default application configuration."""

    APP_NAME = "CYBERGRID"
    APP_VERSION = "3.0.0-phase3"
    PHASE = 3

    # Read from environment; never embed real secrets in source code.
    SECRET_KEY = os.environ.get("CYBERGRID_SECRET_KEY", "dev-local-only-not-for-prod")
    HOST = os.environ.get("CYBERGRID_HOST", "127.0.0.1")
    PORT = int(os.environ.get("CYBERGRID_PORT", "5000"))
    DEBUG = os.environ.get("CYBERGRID_DEBUG", "false").lower() == "true"

    # Upload validation
    DATASETS_FOLDER = str(DATASETS_DIR)
    UPLOAD_FOLDER = str(UPLOADS_DIR)
    STORE_PERSIST_PATH = str(DATASETS_DIR / "history_store.json")
    ALLOWED_EXTENSIONS = {"csv", "txt"}
    MAX_CONTENT_LENGTH = 25 * 1024 * 1024  # 25 MB limit

    # CORS origins for local Vite development server
    CORS_ORIGINS = [
        origin.strip()
        for origin in os.environ.get(
            "CYBERGRID_CORS_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173",
        ).split(",")
        if origin.strip()
    ]

    # Default rule-based threat detection thresholds
    DEFAULT_RULES = {
        "failed_login_threshold": 5,      # Total failed logins from same IP
        "window_minutes": 5,              # Sliding window size (minutes)
        "burst_threshold": 15,            # Total auth attempts from same IP in window
        "compromise_after_failures": 3,   # Failed attempts before a successful login
    }
