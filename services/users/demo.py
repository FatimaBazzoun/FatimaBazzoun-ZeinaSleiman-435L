"""Run localhost-only Postman scenarios with separate in-memory databases."""

from multiprocessing import Process
import os
import secrets


SCENARIOS = {"normal": 5201, "internal-error": 5202, "audit-unavailable": 5203, "rate-limit": 5204}


def run_scenario(scenario, port):
    os.environ["PYTHON_DOTENV_DISABLED"] = "1"
    os.environ["JWT_SECRET_KEY"] = secrets.token_hex(32)
    os.environ["SQLALCHEMY_DATABASE_URI"] = "sqlite://"

    from app import app, db, User
    from services.users.serve import configure_users_service
    from services.users.rate_limit import LoginRateLimit
    from waitress import serve
    from werkzeug.security import generate_password_hash

    config = (2, 60) if scenario == "rate-limit" else (100, 60)
    configure_users_service(app, LoginRateLimit(*config))
    with app.app_context():
        assert db.engine.url.get_backend_name() == "sqlite"
        assert db.engine.url.database in (None, "", ":memory:")
        db.create_all()
        password = generate_password_hash("sprint2-demo-only")
        db.session.add_all([
            User(full_name="Demo Administrator", username="demo_admin", email="admin@example.test",
                 password_hash=password, department="Test", role="Security Administrator", account_status="Active"),
            User(full_name="Demo Employee", username="demo_employee", email="employee@example.test",
                 password_hash=password, department="Test", role="Regular Employee/User", account_status="Active"),
        ])
        db.session.commit()
        with db.engine.begin() as connection:
            if scenario == "internal-error":
                connection.exec_driver_sql('ALTER TABLE "user" RENAME TO unavailable_users')
            if scenario == "audit-unavailable":
                connection.exec_driver_sql("""
                    CREATE TRIGGER fail_demo_audit BEFORE INSERT ON audit_log
                    BEGIN SELECT RAISE(ABORT, 'demo audit store unavailable'); END
                """)

    print(f"{scenario}: http://127.0.0.1:{port}", flush=True)
    serve(app, host="127.0.0.1", port=port)


def main():
    servers = [Process(target=run_scenario, args=(scenario, port)) for scenario, port in SCENARIOS.items()]
    for server in servers:
        server.start()
    try:
        while all(server.is_alive() for server in servers):
            servers[0].join(timeout=0.5)
        raise SystemExit("A demo server exited. Check for a port conflict or the error above.")
    except KeyboardInterrupt:
        pass
    finally:
        for server in servers:
            if server.is_alive():
                server.terminate()
        for server in servers:
            server.join()


if __name__ == "__main__":
    main()
