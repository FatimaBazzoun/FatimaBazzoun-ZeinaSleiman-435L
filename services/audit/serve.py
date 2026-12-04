"""Run the Security Audit Logging service and its operational probes."""

import logging
import os

from flask import jsonify, request
from sqlalchemy.exc import SQLAlchemyError
from waitress import serve


AUDIT_ENDPOINTS = frozenset({"create_log", "get_logs", "search_logs", "get_logs_by_user", "get_log", "delete_log"})
READINESS_ACTION = "AUDIT_READINESS_CHECK"


def probe_audit_storage(engine, audit_table):
    """Verify audit storage can be read and written, then discard the probe row."""
    with engine.connect() as connection:
        transaction = connection.begin()
        try:
            connection.execute(audit_table.select().limit(1)).first()
            connection.execute(audit_table.insert(), {
                "action": READINESS_ACTION,
                "description": "Temporary readiness probe",
                "severity": "Information",
                "related_service": "Security Audit Logging",
            })
        finally:
            transaction.rollback()


def configure_audit_service(application, db, audit_table, *, endpoints=AUDIT_ENDPOINTS):
    supported = endpoints | {"health", "ready"}

    @application.before_request
    def restrict_routes():
        if request.endpoint is not None and request.endpoint not in supported:
            return jsonify(error="Resource not found"), 404

    @application.errorhandler(404)
    def missing_route(_error):
        return jsonify(error="Resource not found"), 404

    @application.errorhandler(500)
    def internal_error(_error):
        return jsonify(error="Internal server error"), 500

    @application.get("/health")
    def health():
        return jsonify(status="alive"), 200, {"Cache-Control": "no-store"}

    @application.get("/ready")
    def ready():
        try:
            probe_audit_storage(db.engine, audit_table)
        except SQLAlchemyError:
            return jsonify(status="not_ready", checks={"audit_storage": "unavailable"}), 503, {"Cache-Control": "no-store"}
        return jsonify(status="ready", checks={"audit_storage": "available"}), 200, {"Cache-Control": "no-store"}


def main():
    from app import AuditLog, app, db

    logging.basicConfig(level=logging.INFO)
    configure_audit_service(app, db, AuditLog.__table__)
    with app.app_context():
        db.create_all()
    serve(app, host=os.getenv("AUDIT_HOST", "127.0.0.1"), port=int(os.getenv("AUDIT_PORT", "5105")))


if __name__ == "__main__":
    main()
