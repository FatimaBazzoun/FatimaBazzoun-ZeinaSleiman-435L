"""Start healthy and faulted Audit fixtures on disposable loopback databases."""

from multiprocessing import Process
import os
import secrets

from werkzeug.security import generate_password_hash

from services.audit.serve import AUDIT_ENDPOINTS, READINESS_ACTION, configure_audit_service


SCENARIOS = {"healthy": 5501, "internal-error": 5502, "write-unavailable": 5503}
DEMO_PASSWORD = "sprint2-audit-demo-only"


def run_scenario(scenario, port, key, password_hash):
    os.environ.update(PYTHON_DOTENV_DISABLED="1", JWT_SECRET_KEY=key, SQLALCHEMY_DATABASE_URI="sqlite://")
    from app import AuditLog, ROLE_REGULAR_EMPLOYEE, ROLE_SECURITY_ADMINISTRATOR, User, app, db
    from waitress import serve

    configure_audit_service(app, db, AuditLog.__table__, endpoints=AUDIT_ENDPOINTS | {"login"})
    with app.app_context():
        assert str(db.engine.url) == "sqlite://"
        db.create_all()
        for role, name in ((ROLE_SECURITY_ADMINISTRATOR, "admin"), (ROLE_REGULAR_EMPLOYEE, "employee")):
            db.session.add(User(full_name=f"Audit Demo {name}", username=f"audit_demo_{name}",
                                email=f"{name}@audit-demo.example.test", department="Security Lab",
                                role=role, account_status="Active", password_hash=password_hash))
        db.session.commit()
        with db.engine.begin() as connection:
            if scenario == "internal-error":
                connection.exec_driver_sql('ALTER TABLE audit_log RENAME TO unavailable_audit_log')
            if scenario == "write-unavailable":
                connection.exec_driver_sql(f"""
                    CREATE TRIGGER reject_demo_audit BEFORE INSERT ON audit_log
                    WHEN new.action IN ('AUDIT_LOG_CREATED', '{READINESS_ACTION}')
                    BEGIN SELECT RAISE(ABORT, 'demo audit write unavailable'); END
                """)

    print(f"{scenario}: http://127.0.0.1:{port}", flush=True)
    serve(app, host="127.0.0.1", port=port)


def main():
    key = secrets.token_hex(32)
    password_hash = generate_password_hash(DEMO_PASSWORD)
    servers = [Process(target=run_scenario, args=(scenario, port, key, password_hash))
               for scenario, port in SCENARIOS.items()]
    for server in servers:
        server.start()
    try:
        while all(server.is_alive() for server in servers):
            servers[0].join(timeout=0.5)
        raise SystemExit("An Audit fixture exited. Check the local ports and the error above.")
    except KeyboardInterrupt:
        pass
    finally:
        for server in servers:
            if server.is_alive():
                server.terminate()
            server.join()


if __name__ == "__main__":
    main()
