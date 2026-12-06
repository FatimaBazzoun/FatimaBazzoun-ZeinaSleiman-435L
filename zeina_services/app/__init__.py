"""
Application factory for the Security Incident Detection and Response
Management System (SIRMS) backend.

Services implemented in this module (Student: Zeina Sleiman):
  - Service 1: Users and Identity Management   -> /users
  - Service 2: Asset Management                 -> /assets
  - Service 3: Incident Management              -> /incidents

Each service is an independent Flask Blueprint that talks to the shared
SQLite database through SQLAlchemy models.
"""
from flask import Flask, jsonify

from app.extensions import db
from app.errors import register_error_handlers


def create_app(config_object="config.Config"):
    app = Flask(__name__)
    app.config.from_object(config_object)

    db.init_app(app)

    # Import models so SQLAlchemy knows every table before create_all()
    from app import models  # noqa: F401

    # Register service blueprints
    from app.services.users import users_bp
    from app.services.assets import assets_bp
    from app.services.incidents import incidents_bp

    app.register_blueprint(users_bp)
    app.register_blueprint(assets_bp)
    app.register_blueprint(incidents_bp)

    register_error_handlers(app)

    @app.get("/")
    def index():
        return jsonify({
            "status": "success",
            "message": "SIRMS backend is running",
            "services": {
                "users": "/users  (Zeina Sleiman)",
                "assets": "/assets  (Zeina Sleiman)",
                "incidents": "/incidents  (Zeina Sleiman)",
            },
        })

    with app.app_context():
        db.create_all()

    return app
