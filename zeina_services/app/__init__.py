"""
Application factory for the Security Incident Detection and Response
Management System (SIRMS) backend.

Services implemented in this module (Student: Zeina Sleiman):
  - Service 1: Users and Identity Management   -> /users
  - Service 2: Asset Management                 -> /assets
  - Service 3: Incident Management              -> /incidents

Each service is an independent Flask Blueprint that talks to the shared
SQLite database through SQLAlchemy models.

Sprint II: the configuration comes from the environment (see config.py),
SIRMS_SERVICES selects which blueprints one process serves (so each service
can run in its own container), and /health and /ready are always available.
"""
import logging
import sqlite3
import time

from flask import Flask, g, jsonify, request
from sqlalchemy.exc import OperationalError

from app.extensions import db
from app.errors import register_error_handlers

SERVICE_OWNERS = {
    "users": "/users  (Zeina Sleiman)",
    "assets": "/assets  (Zeina Sleiman)",
    "incidents": "/incidents  (Zeina Sleiman)",
}


def create_app(config=None):
    """Create the app. `config` is a dict of overrides (used by the tests)."""
    from config import load_config

    app = Flask(__name__)
    settings = load_config()
    if config:
        settings.update(config)
    app.config.update(settings)
    app.logger.setLevel(logging.INFO)
    app.logger.propagate = False

    db.init_app(app)

    # Import models so SQLAlchemy knows every table before create_all()
    from app import models  # noqa: F401

    # Register only the service blueprints selected by SIRMS_SERVICES
    from app.health import health_bp
    from app.services.users import users_bp
    from app.services.assets import assets_bp
    from app.services.incidents import incidents_bp

    blueprints = {"users": users_bp, "assets": assets_bp, "incidents": incidents_bp}
    for name in app.config["SERVICES"]:
        app.register_blueprint(blueprints[name])
    app.register_blueprint(health_bp)

    register_error_handlers(app)
    _register_request_hooks(app)

    @app.get("/")
    def index():
        return jsonify({
            "status": "success",
            "message": "SIRMS backend is running",
            "services": {name: SERVICE_OWNERS[name] for name in app.config["SERVICES"]},
        })

    with app.app_context():
        db.create_all()
        from app.models.incident import ensure_incident_indexes
        ensure_incident_indexes(db.engine)

    return app


def _register_request_hooks(app):
    @app.before_request
    def start_timer_and_faults():
        g.request_started = time.perf_counter()
        # Demo-only fault injection, off unless SIRMS_FAULT_INJECTION=1.
        # It lets the 500 and 503 handlers be shown in Postman on demand.
        if app.config["FAULT_INJECTION"]:
            fault = request.headers.get("X-Simulate-Fault", "").lower()
            if fault == "internal":
                raise RuntimeError("Simulated unexpected failure with internal detail: db_password=hunter2")
            if fault == "unavailable":
                raise OperationalError("SELECT 1", {}, sqlite3.OperationalError("unable to open database file"))

    @app.after_request
    def log_request(response):
        started = g.pop("request_started", None)
        if started is not None and not app.config["TESTING"]:
            app.logger.info("%s %s -> %s (%.1f ms)", request.method, request.path,
                            response.status_code, (time.perf_counter() - started) * 1000)
        return response
