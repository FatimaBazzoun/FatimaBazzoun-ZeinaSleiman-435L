"""Run disposable Threat Intelligence records fixtures on localhost."""

from multiprocessing import Process
import os
import secrets

from werkzeug.security import generate_password_hash

from services.threats.serve import THREAT_ENDPOINTS, configure_threat_service


SCENARIOS = {"normal": 5401, "internal-error": 5402, "write-unavailable": 5403}


def run_scenario(scenario, port, key, password_hash):
    os.environ.update(PYTHON_DOTENV_DISABLED="1", JWT_SECRET_KEY=key, SQLALCHEMY_DATABASE_URI="sqlite://")
    from app import ROLE_REGULAR_EMPLOYEE, ROLE_SECURITY_ADMINISTRATOR, User, app, db
    from waitress import serve

    configure_threat_service(app, endpoints=THREAT_ENDPOINTS | {"login"})
    with app.app_context():
        assert str(db.engine.url) == "sqlite://"
        db.create_all()
        for role, name in ((ROLE_SECURITY_ADMINISTRATOR, "admin"), (ROLE_REGULAR_EMPLOYEE, "employee")):
            db.session.add(User(full_name=f"Threat Demo {name}", username=f"threat_demo_{name}",
                                email=f"{name}@threat-demo.example.test", department="Security Lab",
                                role=role, account_status="Active", password_hash=password_hash))
        db.session.commit()
        with db.engine.begin() as connection:
            if scenario == "internal-error":
                connection.exec_driver_sql("ALTER TABLE threat RENAME TO unavailable_threat")
            elif scenario == "write-unavailable":
                connection.exec_driver_sql("""
                    CREATE TRIGGER reject_demo_audit BEFORE INSERT ON audit_log
                    WHEN new.action = 'THREAT_CREATED'
                    BEGIN SELECT RAISE(ABORT, 'demo audit write unavailable'); END
                """)
    print(f"{scenario}: http://127.0.0.1:{port}", flush=True)
    serve(app, host="127.0.0.1", port=port)


def main():
    key = secrets.token_hex(32)
    password_hash = generate_password_hash("sprint2-threat-demo-only")
    servers = [Process(target=run_scenario, args=(scenario, port, key, password_hash))
               for scenario, port in SCENARIOS.items()]
    for server in servers:
        server.start()
    try:
        while all(server.is_alive() for server in servers):
            servers[0].join(timeout=0.5)
        raise SystemExit("A Threat fixture exited. Check the local ports and the error above.")
    except KeyboardInterrupt:
        pass
    finally:
        for server in servers:
            if server.is_alive():
                server.terminate()
            server.join()


if __name__ == "__main__":
    main()
