"""
Sprint II - Health and Readiness Checks (Services 1, 2 and 3).
Author: Zeina Sleiman

GET /health  liveness: the process is up. Always 200. No dependency is checked.
GET /ready   readiness: the database, the signing key and every required
             dependency URL are checked. 200 when all pass, 503 when one fails.

Both routes are public so that Docker and an operator can call them without
a token. They return only pass/fail data, never connection strings or keys.
"""
import time
import urllib.error
import urllib.request

from flask import Blueprint, current_app, jsonify
from sqlalchemy import text

from app.extensions import db

health_bp = Blueprint("health", __name__)
STARTED_AT = time.time()


def check_database():
    started = time.perf_counter()
    try:
        db.session.execute(text("SELECT 1"))
        return {"status": "up", "latency_ms": round((time.perf_counter() - started) * 1000, 2)}
    except Exception as err:  # every failure means "not ready"
        db.session.rollback()
        return {"status": "down", "error": type(err).__name__}


def check_dependency(url, timeout):
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            ok = 200 <= response.status < 300
        result = {"status": "up" if ok else "down"}
    except (urllib.error.URLError, OSError, ValueError) as err:
        result = {"status": "down", "error": type(err).__name__}
    result["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
    return result


@health_bp.get("/health")
def health():
    """Zeina Sleiman - GET /health - liveness probe"""
    return jsonify({"status": "success", "state": "alive",
                    "services": list(current_app.config["SERVICES"]),
                    "environment": current_app.config["ENV_NAME"],
                    "uptime_seconds": round(time.time() - STARTED_AT, 1)}), 200


@health_bp.get("/ready")
def ready():
    """Zeina Sleiman - GET /ready - readiness probe with dependency checks"""
    config = current_app.config
    checks = {
        "database": check_database(),
        "signing_key": {"status": "up" if config.get("SECRET_KEY") else "down"},
    }
    for name, url in config["DEPENDENCY_URLS"].items():
        checks[f"dependency:{name}"] = check_dependency(url, config["DEPENDENCY_TIMEOUT_SECONDS"])

    failed = sorted(name for name, result in checks.items() if result["status"] != "up")
    body = {"status": "success" if not failed else "error",
            "state": "ready" if not failed else "not ready",
            "services": list(config["SERVICES"]), "checks": checks}
    if failed:
        body["message"] = "Service is not ready: " + ", ".join(failed)
        response = jsonify(body)
        response.headers["Retry-After"] = "30"
        return response, 503
    return jsonify(body), 200
