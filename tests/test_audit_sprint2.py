from flask import Flask
from flask_sqlalchemy import SQLAlchemy

from services.audit.serve import READINESS_ACTION, configure_audit_service, probe_audit_storage
from test_security_audit import AuditLog, User, api, app, db, send  # noqa: F401


def test_readiness_probe_rolls_back_and_does_not_change_audit_list(api):
    original = send(api, "list").json
    with app.app_context():
        probe_audit_storage(db.engine, AuditLog.__table__)
    assert send(api, "list").json == original
    created = send(api, "create")
    assert created.status_code == 201
    assert created.json["log_id"] == original[-1]["id"] + 1


def test_probes_show_writable_storage_failure_and_recovery():
    service = Flask(__name__)
    service.config["SQLALCHEMY_DATABASE_URI"] = "sqlite://"
    database = SQLAlchemy(service)
    User.__table__.to_metadata(database.metadata)
    table = AuditLog.__table__.to_metadata(database.metadata)
    configure_audit_service(service, database, table)
    with service.app_context():
        database.create_all()
    client = service.test_client()
    assert client.get("/health").json == {"status": "alive"}
    ready = client.get("/ready")
    assert ready.status_code == 200 and ready.headers["Cache-Control"] == "no-store"
    assert ready.json == {"status": "ready", "checks": {"audit_storage": "available"}}

    with service.app_context(), database.engine.begin() as connection:
        connection.exec_driver_sql("""
            CREATE TRIGGER blocked_write BEFORE INSERT ON audit_log
            BEGIN SELECT RAISE(ABORT, 'private storage failure'); END
        """)
    failed = client.get("/ready")
    assert failed.status_code == 503 and failed.headers["Cache-Control"] == "no-store"
    assert failed.json == {"status": "not_ready", "checks": {"audit_storage": "unavailable"}}
    assert client.get("/health").status_code == 200

    with service.app_context(), database.engine.begin() as connection:
        connection.exec_driver_sql("DROP TRIGGER blocked_write")
        assert connection.execute(table.select().where(table.c.action == READINESS_ACTION)).all() == []
    assert client.get("/ready").status_code == 200


def test_dedicated_service_hides_unexpected_errors_and_other_routes():
    service = Flask(__name__)

    @service.get("/logs")
    def get_logs():
        raise RuntimeError("private fixture detail")

    @service.get("/users")
    def get_users():
        return "users fixture"

    configure_audit_service(service, None, None)
    client = service.test_client()
    failure = client.get("/logs")
    assert failure.status_code == 500 and failure.json == {"error": "Internal server error"}
    for path in ("/users", "/missing"):
        missing = client.get(path)
        assert missing.status_code == 404 and missing.json == {"error": "Resource not found"}
