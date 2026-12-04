import os
import secrets

import pytest
from flask_jwt_extended import create_access_token
from werkzeug.security import check_password_hash, generate_password_hash


# These are process-local test settings. They are set before importing the
# application so pytest always uses an isolated in-memory database.
os.environ["SQLALCHEMY_DATABASE_URI"] = "sqlite://"
os.environ["JWT_SECRET_KEY"] = secrets.token_urlsafe(32)

from app import (  # noqa: E402
    Asset,
    ROLE_AUDITOR,
    ROLE_REGULAR_EMPLOYEE,
    ROLE_SECURITY_ADMINISTRATOR,
    ROLE_SECURITY_ANALYST,
    User,
    app,
    db,
)


API_PREFIX = "/Fatima-Bazzoun-Zeina"


def generated_password():
    """Return a unique test-only password without embedding a real credential."""

    return f"A1a-{secrets.token_urlsafe(24)}"


def authorization(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def api():
    app.config.update(TESTING=True)
    passwords = {name: generated_password() for name in (
        "admin", "employee", "other_employee", "auditor", "analyst",
        "owned_user", "deletable_user",
    )}

    with app.app_context():
        assert db.engine.url.get_backend_name() == "sqlite"
        assert db.engine.url.database in (None, "", ":memory:")
        db.drop_all()
        db.create_all()

        users = {
            "admin": User(
                full_name="Administrator",
                username="admin_user",
                email="admin@example.test",
                password_hash=generate_password_hash(passwords["admin"]),
                department="Security",
                role=ROLE_SECURITY_ADMINISTRATOR,
                account_status="Active",
            ),
            "employee": User(
                full_name="Employee One",
                username="employee_one",
                email="employee.one@example.test",
                password_hash=generate_password_hash(passwords["employee"]),
                department="IT",
                role=ROLE_REGULAR_EMPLOYEE,
                account_status="Active",
            ),
            "other_employee": User(
                full_name="Employee Two",
                username="employee_two",
                email="employee.two@example.test",
                password_hash=generate_password_hash(passwords["other_employee"]),
                department="HR",
                role=ROLE_REGULAR_EMPLOYEE,
                account_status="Active",
            ),
            "auditor": User(
                full_name="Auditor",
                username="auditor_user",
                email="auditor@example.test",
                password_hash=generate_password_hash(passwords["auditor"]),
                department="Audit",
                role=ROLE_AUDITOR,
                account_status="Active",
            ),
            "analyst": User(
                full_name="Analyst",
                username="analyst_user",
                email="analyst@example.test",
                password_hash=generate_password_hash(passwords["analyst"]),
                department="SOC",
                role=ROLE_SECURITY_ANALYST,
                account_status="Active",
            ),
            "owned_user": User(
                full_name="Asset Owner",
                username="asset_owner",
                email="asset.owner@example.test",
                password_hash=generate_password_hash(passwords["owned_user"]),
                department="IT",
                role=ROLE_REGULAR_EMPLOYEE,
                account_status="Active",
            ),
            "deletable_user": User(
                full_name="Deletable User",
                username="deletable_user",
                email="deletable@example.test",
                password_hash=generate_password_hash(passwords["deletable_user"]),
                department="IT",
                role=ROLE_REGULAR_EMPLOYEE,
                account_status="Active",
            ),
        }
        db.session.add_all(users.values())
        db.session.flush()

        protected_asset = Asset(
            name="Owned Test Server",
            asset_type="Server",
            ip_address="192.0.2.10",
            department="IT",
            owner="Asset Owner",
            owner_id=users["owned_user"].id,
            criticality="High",
            status="Active",
        )
        db.session.add(protected_asset)
        db.session.commit()

        ids = {name: user.id for name, user in users.items()}
        tokens = {
            name: create_access_token(identity=str(user_id))
            for name, user_id in ids.items()
        }
        protected_asset_id = protected_asset.id

    yield {
        "client": app.test_client(),
        "ids": ids,
        "tokens": tokens,
        "passwords": passwords,
        "protected_asset_id": protected_asset_id,
    }

    with app.app_context():
        db.session.remove()
        db.drop_all()


def test_registration_login_and_password_hashing_regression(api):
    password = generated_password()
    response = api["client"].post(
        f"{API_PREFIX}/users/register",
        json={
            "full_name": "New Employee",
            "username": "new_employee",
            "email": "new.employee@example.test",
            "password": password,
            "department": "IT",
            "role": ROLE_REGULAR_EMPLOYEE,
        },
    )
    assert response.status_code == 201
    assert "password" not in response.json
    assert "password_hash" not in response.json

    with app.app_context():
        user = db.session.execute(
            db.select(User).where(User.username == "new_employee")
        ).scalar_one()
        assert user.password_hash != password
        assert check_password_hash(user.password_hash, password)

    login = api["client"].post(
        f"{API_PREFIX}/users/login",
        json={"email": "new.employee@example.test", "password": password},
    )
    assert login.status_code == 200
    assert login.json["access_token"]

    duplicate_username = api["client"].post(
        f"{API_PREFIX}/users/register",
        json={
            "full_name": "Duplicate Username",
            "username": "new_employee",
            "email": "different.email@example.test",
            "password": generated_password(),
            "department": "IT",
            "role": ROLE_REGULAR_EMPLOYEE,
        },
    )
    assert duplicate_username.status_code == 409

    duplicate_email = api["client"].post(
        f"{API_PREFIX}/users/register",
        json={
            "full_name": "Duplicate Email",
            "username": "different_employee",
            "email": "new.employee@example.test",
            "password": generated_password(),
            "department": "IT",
            "role": ROLE_REGULAR_EMPLOYEE,
        },
    )
    assert duplicate_email.status_code == 409

    invalid_email = api["client"].post(
        f"{API_PREFIX}/users/register",
        json={
            "full_name": "Invalid Email",
            "username": "invalid_email",
            "email": "not-an-email",
            "password": generated_password(),
            "department": "IT",
            "role": ROLE_REGULAR_EMPLOYEE,
        },
    )
    assert invalid_email.status_code == 400

    unauthorized_privileged_registration = api["client"].post(
        f"{API_PREFIX}/users/register",
        json={
            "full_name": "Unauthorized Analyst",
            "username": "unauthorized_analyst",
            "email": "unauthorized.analyst@example.test",
            "password": generated_password(),
            "department": "SOC",
            "role": ROLE_SECURITY_ANALYST,
        },
    )
    assert unauthorized_privileged_registration.status_code == 403

    invalid_login = api["client"].post(
        f"{API_PREFIX}/users/login",
        json={"username": "new_employee", "password": generated_password()},
    )
    assert invalid_login.status_code == 401


def test_update_user_permissions_and_validation(api):
    client = api["client"]
    ids = api["ids"]
    tokens = api["tokens"]

    admin_update = client.put(
        f"{API_PREFIX}/users/{ids['employee']}",
        headers=authorization(tokens["admin"]),
        json={
            "full_name": "Employee One Updated",
            "email": "employee.one.updated@example.test",
            "department": "Cybersecurity",
        },
    )
    assert admin_update.status_code == 200
    assert admin_update.json["user"]["email"] == "employee.one.updated@example.test"
    assert "password_hash" not in admin_update.json["user"]

    own_update = client.put(
        f"{API_PREFIX}/users/{ids['employee']}",
        headers=authorization(tokens["employee"]),
        json={"department": "Security Operations"},
    )
    assert own_update.status_code == 200

    other_update = client.put(
        f"{API_PREFIX}/users/{ids['other_employee']}",
        headers=authorization(tokens["employee"]),
        json={"department": "Unauthorized"},
    )
    assert other_update.status_code == 403

    for role in ("auditor", "analyst"):
        denied = client.put(
            f"{API_PREFIX}/users/{ids['employee']}",
            headers=authorization(tokens[role]),
            json={"department": "Unauthorized"},
        )
        assert denied.status_code == 403

    duplicate_email = client.put(
        f"{API_PREFIX}/users/{ids['other_employee']}",
        headers=authorization(tokens["admin"]),
        json={"email": "employee.one.updated@example.test"},
    )
    assert duplicate_email.status_code == 409

    invalid_email = client.put(
        f"{API_PREFIX}/users/{ids['other_employee']}",
        headers=authorization(tokens["admin"]),
        json={"email": "not-an-email"},
    )
    assert invalid_email.status_code == 400

    privilege_change = client.put(
        f"{API_PREFIX}/users/{ids['employee']}",
        headers=authorization(tokens["employee"]),
        json={"role": ROLE_SECURITY_ADMINISTRATOR},
    )
    assert privilege_change.status_code == 400

    with app.app_context():
        employee = db.session.get(User, ids["employee"])
        assert employee.role == ROLE_REGULAR_EMPLOYEE


def test_delete_user_is_admin_only_and_preserves_related_assets(api):
    client = api["client"]
    ids = api["ids"]
    tokens = api["tokens"]

    missing_token = client.delete(f"{API_PREFIX}/users/{ids['deletable_user']}")
    assert missing_token.status_code == 401

    unauthorized = client.delete(
        f"{API_PREFIX}/users/{ids['deletable_user']}",
        headers=authorization(tokens["employee"]),
    )
    assert unauthorized.status_code == 403

    for role in ("auditor", "analyst"):
        denied = client.delete(
            f"{API_PREFIX}/users/{ids['deletable_user']}",
            headers=authorization(tokens[role]),
        )
        assert denied.status_code == 403

    blocked_by_asset = client.delete(
        f"{API_PREFIX}/users/{ids['owned_user']}",
        headers=authorization(tokens["admin"]),
    )
    assert blocked_by_asset.status_code == 409
    with app.app_context():
        assert db.session.get(User, ids["owned_user"]) is not None
        assert db.session.get(Asset, api["protected_asset_id"]) is not None

    deleted = client.delete(
        f"{API_PREFIX}/users/{ids['deletable_user']}",
        headers=authorization(tokens["admin"]),
    )
    assert deleted.status_code == 200
    assert deleted.json["user_id"] == ids["deletable_user"]
    with app.app_context():
        assert db.session.get(User, ids["deletable_user"]) is None
        assert db.session.get(Asset, api["protected_asset_id"]) is not None


def test_list_and_get_user_authorization_and_safe_response(api):
    client = api["client"]
    ids = api["ids"]
    tokens = api["tokens"]

    missing_token = client.get(f"{API_PREFIX}/users")
    assert missing_token.status_code == 401

    for role in ("admin", "auditor"):
        response = client.get(
            f"{API_PREFIX}/users", headers=authorization(tokens[role])
        )
        assert response.status_code == 200
        assert len(response.json["users"]) == len(ids)
        assert all("password_hash" not in user for user in response.json["users"])

    for role in ("employee", "analyst"):
        response = client.get(
            f"{API_PREFIX}/users", headers=authorization(tokens[role])
        )
        assert response.status_code == 403

    admin_get = client.get(
        f"{API_PREFIX}/users/auditor_user", headers=authorization(tokens["admin"])
    )
    assert admin_get.status_code == 200
    assert admin_get.json["user"]["id"] == ids["auditor"]

    own_get = client.get(
        f"{API_PREFIX}/users/employee_one", headers=authorization(tokens["employee"])
    )
    assert own_get.status_code == 200

    other_get = client.get(
        f"{API_PREFIX}/users/employee_two", headers=authorization(tokens["employee"])
    )
    assert other_get.status_code == 403

    analyst_get = client.get(
        f"{API_PREFIX}/users/employee_one", headers=authorization(tokens["analyst"])
    )
    assert analyst_get.status_code == 403

    missing = client.get(
        f"{API_PREFIX}/users/no_such_user", headers=authorization(tokens["admin"])
    )
    assert missing.status_code == 404


def test_inactive_account_is_rejected_and_asset_api_still_works(api):
    client = api["client"]
    ids = api["ids"]
    tokens = api["tokens"]

    with app.app_context():
        auditor = db.session.get(User, ids["auditor"])
        auditor.account_status = "Suspended"
        db.session.commit()

    suspended_login = client.post(
        f"{API_PREFIX}/users/login",
        json={
            "username": "auditor_user",
            "password": api["passwords"]["auditor"],
        },
    )
    assert suspended_login.status_code == 401

    suspended = client.get(
        f"{API_PREFIX}/users", headers=authorization(tokens["auditor"])
    )
    assert suspended.status_code == 401

    created_asset = client.post(
        f"{API_PREFIX}/assets",
        headers=authorization(tokens["admin"]),
        json={
            "name": "Regression Server",
            "asset_type": "Server",
            "ip_address": "198.51.100.10",
            "department": "IT",
            "owner": "Administrator",
            "criticality": "Medium",
        },
    )
    assert created_asset.status_code == 201

    assets = client.get(
        f"{API_PREFIX}/assets", headers=authorization(tokens["admin"])
    )
    assert assets.status_code == 200
    assert any(asset["name"] == "Regression Server" for asset in assets.json)
