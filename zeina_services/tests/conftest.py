"""
Shared pytest fixtures for Services 1-3. Author: Zeina Sleiman

Controlled test configuration: every test gets a new SQLite file in pytest's
temporary folder and a test-only signing key. The demonstration database
(database/sirms.db) is never opened, so tests cannot corrupt it.
"""
import os
import sys

import bcrypt
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app  # noqa: E402
from app.auth import generate_token  # noqa: E402
from app.extensions import db  # noqa: E402
from app.models import Asset, Incident, User  # noqa: E402

PASSWORD = "Passw0rd!"
TEST_KEY = "test-only-signing-key-0123456789-abcdefghij"
USERS = [("admin", "Security Administrator", "Active"), ("analyst1", "Security Analyst", "Active"),
         ("auditor1", "Auditor", "Active"), ("user1", "Regular User", "Active"),
         ("suspended1", "Regular User", "Suspended"), ("analyst2", "Security Analyst", "Active"),
         ("user2", "Regular User", "Active")]


@pytest.fixture(scope="session")
def password_hash():
    """bcrypt is slow on purpose, so the test password is hashed once per run."""
    return bcrypt.hashpw(PASSWORD.encode(), bcrypt.gensalt(rounds=4)).decode()


@pytest.fixture
def app(tmp_path, password_hash):
    database = (tmp_path / "test.db").as_posix()
    application = create_app({"ENV_NAME": "testing", "TESTING": True,
                              "SQLALCHEMY_DATABASE_URI": "sqlite:///" + database,
                              "SECRET_KEY": TEST_KEY, "SECRET_KEY_PREVIOUS": None,
                              "SERVICES": ("users", "assets", "incidents"),
                              "DEPENDENCY_URLS": {}, "FAULT_INJECTION": True})
    with application.app_context():
        for name, role, status in USERS:
            db.session.add(User(full_name=name.title(), username=name, email=f"{name}@sirms.test",
                                password_hash=password_hash, department="Security",
                                role=role, account_status=status))
        db.session.flush()
        db.session.add(Asset(asset_name="Finance DB Server", asset_type="Server", ip_address="10.0.1.10",
                             department="Finance", owner_id=4, criticality_level="Critical"))
        db.session.add(Asset(asset_name="HR Workstation 07", asset_type="Workstation", ip_address="10.0.2.57",
                             department="HR", owner_id=1, criticality_level="Medium"))
        db.session.flush()
        db.session.add(Incident(title="Phishing email", description="Credential request by email.",
                                category="Phishing Attack", severity="Medium", reporter_id=4, asset_id=1))
        db.session.commit()
        yield application
        db.session.remove()
        db.engine.dispose()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def auth(app):
    """auth('admin') -> Authorization header for that seeded user."""
    def make(username):
        user = User.query.filter_by(username=username).one()
        return {"Authorization": f"Bearer {generate_token(user)}"}
    return make
