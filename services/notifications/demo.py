"""Run disposable Notification and Alert Management records fixtures on localhost."""

from multiprocessing import Process
import os
import secrets

from werkzeug.security import generate_password_hash

from services.notifications.serve import NOTIFICATION_ENDPOINTS, configure_notification_service


SCENARIOS = {"normal": 5801, "internal-error": 5802, "write-unavailable": 5803}


def run_scenario(scenario, port, key, password_hash):
    os.environ.update(PYTHON_DOTENV_DISABLED="1", JWT_SECRET_KEY=key, SQLALCHEMY_DATABASE_URI="sqlite://")
    from app import ROLE_REGULAR_EMPLOYEE, ROLE_SECURITY_ADMINISTRATOR, User, app, db
    from waitress import serve

    configure_notification_service(app, endpoints=NOTIFICATION_ENDPOINTS | {"login"})
    with app.app_context():
        assert str(db.engine.url) == "sqlite://"
        db.create_all()
        for role, name in ((ROLE_SECURITY_ADMINISTRATOR, "admin"), (ROLE_REGULAR_EMPLOYEE, "employee")):
            db.session.add(User(full_name=f"Notification Demo {name}", username=f"notification_demo_{name}",
                                email=f"{name}@notification-demo.example.test", department="Security Lab",
                                role=role, account_status="Active", password_hash=password_hash))
        db.session.commit()
        with db.engine.begin() as connection:
            if scenario == "internal-error":
                connection.exec_driver_sql("ALTER TABLE notification RENAME TO unavailable_notification")
            elif scenario == "write-unavailable":
                connection.exec_driver_sql("""
                    CREATE TRIGGER reject_demo_notification BEFORE INSERT ON notification
                    BEGIN SELECT RAISE(ABORT, 'demo notification write unavailable'); END
                """)

    print(f"{scenario}: http://127.0.0.1:{port}", flush=True)
    serve(app, host="127.0.0.1", port=port)


def main():
    key = secrets.token_hex(32)
    password_hash = generate_password_hash("sprint2-notification-demo-only")
    servers = [Process(target=run_scenario, args=(scenario, port, key, password_hash))
               for scenario, port in SCENARIOS.items()]
    for server in servers:
        server.start()
    try:
        while all(server.is_alive() for server in servers):
            servers[0].join(timeout=0.5)
        raise SystemExit("A Notification fixture exited. Check the local ports and the error above.")
    except KeyboardInterrupt:
        pass
    finally:
        for server in servers:
            if server.is_alive():
                server.terminate()
            server.join()


if __name__ == "__main__":
    main()
