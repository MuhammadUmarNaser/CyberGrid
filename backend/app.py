"""CYBERGRID Flask Backend Entry Point (Phase 1)."""

from app import create_app
from config import Config

app = create_app(Config)

if __name__ == "__main__":
    print(f"Starting {Config.APP_NAME} API ({Config.APP_VERSION}) on http://{Config.HOST}:{Config.PORT}")
    app.run(host=Config.HOST, port=Config.PORT, debug=Config.DEBUG)
