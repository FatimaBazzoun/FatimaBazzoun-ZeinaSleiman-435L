"""
Entry point. Author: Zeina Sleiman

    python run.py     -> starts the API (development server, or waitress in production)

Sprint II: host, port, services and keys come from the environment (see
config.py and .env.example). Nothing sensitive is written in this file.
"""
import os
import sys

from config import ConfigError, load_env_file, safe_summary

load_env_file()

try:
    from app import create_app
    app = create_app()
except ConfigError as err:
    sys.exit(f"Configuration error: {err}")

if __name__ == "__main__":
    host = os.environ.get("SIRMS_HOST", "127.0.0.1")
    port = int(os.environ.get("SIRMS_PORT", "5000"))
    print("Configuration:", safe_summary(app.config), flush=True)
    if app.config["ENV_NAME"] == "production":
        from waitress import serve
        print(f"Serving on http://{host}:{port} (waitress)", flush=True)
        serve(app, host=host, port=port, threads=4)
    else:
        app.run(host=host, port=port, debug=False)
