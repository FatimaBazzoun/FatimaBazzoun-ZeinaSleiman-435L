"""Run isolated loopback scenarios for the Sprint II Assets collection."""

from multiprocessing import Process
import os
import secrets

from werkzeug.security import generate_password_hash

from services.assets.cache import AssetListCache
from services.assets.serve import ASSET_ENDPOINTS, configure_assets_service


SCENARIOS = {"normal": 5301, "internal-error": 5302, "audit-unavailable": 5303}
DEMO_PASSWORD = "sprint2-assets-demo-only"


def run_scenario(scenario, port, signing_key, password_hash):
    os.environ["PYTHON_DOTENV_DISABLED"] = "1"
    os.environ["JWT_SECRET_KEY"] = signing_key
    os.environ["SQLALCHEMY_DATABASE_URI"] = "sqlite://"

    from app import Asset, ROLE_REGULAR_EMPLOYEE, ROLE_SECURITY_ADMINISTRATOR, User, app, db
    from waitress import serve

    configure_assets_service(app, AssetListCache(300), endpoints=ASSET_ENDPOINTS | {"login"})
    with app.app_context():
        assert db.engine.url.get_backend_name() == "sqlite"
        assert db.engine.url.database in (None, "", ":memory:")
        db.create_all()
        for role, name in ((ROLE_SECURITY_ADMINISTRATOR, "admin"), (ROLE_REGULAR_EMPLOYEE, "employee")):
            db.session.add(User(full_name=f"Asset Demo {name}", username=f"asset_demo_{name}",
                                email=f"{name}@asset-demo.example.test", department="Security Lab",
                                role=role, account_status="Active", password_hash=password_hash))
        db.session.add(Asset(name="Inventory Demo Server", asset_type="Server", ip_address="198.51.100.20",
                             department="Security Lab", owner="Asset Demo admin", criticality="High", status="Active"))
        db.session.commit()
        with db.engine.begin() as connection:
            if scenario == "internal-error":
                connection.exec_driver_sql('ALTER TABLE asset RENAME TO unavailable_asset_table')
            if scenario == "audit-unavailable":
                connection.exec_driver_sql("""
                    CREATE TRIGGER reject_demo_audit BEFORE INSERT ON audit_log
                    BEGIN SELECT RAISE(ABORT, 'demo audit storage unavailable'); END
                """)
    print(f"{scenario}: http://127.0.0.1:{port}", flush=True)
    serve(app, host="127.0.0.1", port=port)


def main():
    signing_key = secrets.token_hex(32)
    password_hash = generate_password_hash(DEMO_PASSWORD)
    servers = [Process(target=run_scenario, args=(scenario, port, signing_key, password_hash))
               for scenario, port in SCENARIOS.items()]
    for server in servers:
        server.start()
    try:
        while all(server.is_alive() for server in servers):
            servers[0].join(timeout=0.5)
        raise SystemExit("A demo server exited. Check the local ports and the error above.")
    except KeyboardInterrupt:
        pass
    finally:
        for server in servers:
            if server.is_alive():
                server.terminate()
            server.join()


if __name__ == "__main__":
    main()
