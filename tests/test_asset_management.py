import os
import secrets

import pytest
from flask_jwt_extended import create_access_token
from werkzeug.security import generate_password_hash


# These settings are process-local and must be in place before importing app.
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


PREFIX = "/Fatima-Bazzoun-Zeina"


def authorization(token):
    return {"Authorization": f"Bearer {token}"}


def generated_password():
    return f"A1a-{secrets.token_urlsafe(24)}"


def asset_payload(**overrides):
    payload = {
        "name": "Primary Test Server",
        "asset_type": "Server",
        "ip_address": "198.51.100.10",
        "operating_system": "Ubuntu 24.04",
        "department": "Security",
        "owner": "Administrator",
        "location": "Data Center A",
        "criticality": "High",
        "status": "Active",
    }
    payload.update(overrides)
    return payload


@pytest.fixture()
def api():
    app.config.update(TESTING=True)
    passwords = {name: generated_password() for name in (
        "admin", "analyst", "auditor", "employee",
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
            "analyst": User(
                full_name="Analyst",
                username="analyst_user",
                email="analyst@example.test",
                password_hash=generate_password_hash(passwords["analyst"]),
                department="SOC",
                role=ROLE_SECURITY_ANALYST,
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
            "employee": User(
                full_name="Employee",
                username="employee_user",
                email="employee@example.test",
                password_hash=generate_password_hash(passwords["employee"]),
                department="IT",
                role=ROLE_REGULAR_EMPLOYEE,
                account_status="Active",
            ),
        }
        db.session.add_all(users.values())
        db.session.commit()
        ids = {role: user.id for role, user in users.items()}
        tokens = {
            role: create_access_token(identity=str(user_id))
            for role, user_id in ids.items()
        }

    yield {
        "client": app.test_client(),
        "ids": ids,
        "tokens": tokens,
    }

    with app.app_context():
        db.session.remove()
        db.drop_all()


def create_asset(api, **overrides):
    payload = asset_payload(owner_id=api["ids"]["admin"], **overrides)
    response = api["client"].post(
        "/assets",
        headers=authorization(api["tokens"]["admin"]),
        json=payload,
    )
    assert response.status_code == 201, response.json
    assert response.json["asset_id"] == response.json["asset"]["id"]
    return response.json["asset"]


def test_asset_creation_populates_optional_fields_owner_and_history(api):
    asset = create_asset(api)

    assert asset["name"] == "Primary Test Server"
    assert asset["asset_type"] == "Server"
    assert asset["operating_system"] == "Ubuntu 24.04"
    assert asset["location"] == "Data Center A"
    assert asset["owner_id"] == api["ids"]["admin"]
    assert asset["owner"] == "Administrator"
    assert asset["status"] == "Active"

    response = api["client"].get(
        f"{PREFIX}/assets/{asset['id']}/history",
        headers=authorization(api["tokens"]["admin"]),
    )
    assert response.status_code == 200
    assert [entry["action"] for entry in response.json["history"]] == ["created"]
    assert response.json["history"][0]["user_id"] == api["ids"]["admin"]


@pytest.mark.parametrize(
    ("override", "expected_error"),
    [
        ({"name": ""}, "Invalid name"),
        ({"asset_type": "Router"}, "Invalid asset_type"),
        ({"ip_address": "not-an-ip"}, "Invalid IP address"),
        ({"criticality": "Urgent"}, "Invalid criticality"),
        ({"status": "Retired"}, "Invalid status"),
        ({"owner_id": 999999}, "Owner user not found"),
    ],
)
def test_asset_creation_validation(api, override, expected_error):
    response = api["client"].post(
        f"{PREFIX}/assets",
        headers=authorization(api["tokens"]["admin"]),
        json=asset_payload(**override),
    )
    assert response.status_code == 400
    assert response.json["error"] == expected_error

    missing = api["client"].post(
        f"{PREFIX}/assets",
        headers=authorization(api["tokens"]["admin"]),
        json={"name": "Incomplete Asset"},
    )
    assert missing.status_code == 400
    assert "Missing required fields" in missing.json["error"]


def test_asset_update_validates_mutable_fields_and_records_changes(api):
    asset = create_asset(api)
    update = api["client"].put(
        f"/assets/{asset['id']}",
        headers=authorization(api["tokens"]["admin"]),
        json={
            "asset_type": "database",
            "ip_address": "198.51.100.11",
            "operating_system": "PostgreSQL 16",
            "location": "Data Center B",
            "department": "Platform",
            "owner": "Auditor",
            "owner_id": api["ids"]["auditor"],
            "criticality": "critical",
            "status": "under maintenance",
        },
    )
    assert update.status_code == 200
    assert update.json["asset_id"] == asset["id"]
    updated = update.json["asset"]
    assert updated["asset_type"] == "Database"
    assert updated["ip_address"] == "198.51.100.11"
    assert updated["operating_system"] == "PostgreSQL 16"
    assert updated["location"] == "Data Center B"
    assert updated["owner_id"] == api["ids"]["auditor"]
    assert updated["criticality"] == "Critical"
    assert updated["status"] == "Under Maintenance"

    for invalid_body in (
        {"asset_type": "Router"},
        {"ip_address": "300.300.300.300"},
        {"criticality": "Urgent"},
        {"status": "Retired"},
        {"username": "not-an-asset-field"},
    ):
        invalid = api["client"].put(
            f"{PREFIX}/assets/{asset['id']}",
            headers=authorization(api["tokens"]["admin"]),
            json=invalid_body,
        )
        assert invalid.status_code == 400

    history = api["client"].get(
        f"/assets/{asset['id']}/history",
        headers=authorization(api["tokens"]["admin"]),
    )
    assert history.status_code == 200
    update_entry = history.json["history"][-1]
    assert update_entry["action"] == "updated"
    assert update_entry["changes"]["status"] == {
        "before": "Active",
        "after": "Under Maintenance",
    }


def test_asset_authorization_matrix_and_deletion_history(api):
    asset = create_asset(api)
    client = api["client"]
    tokens = api["tokens"]

    for role in ("analyst", "auditor", "employee"):
        create_denied = client.post(
            f"{PREFIX}/assets",
            headers=authorization(tokens[role]),
            json=asset_payload(name=f"{role} denied", ip_address="198.51.100.50"),
        )
        assert create_denied.status_code == 403

        update_denied = client.put(
            f"{PREFIX}/assets/{asset['id']}",
            headers=authorization(tokens[role]),
            json={"department": "Unauthorized"},
        )
        assert update_denied.status_code == 403

        delete_denied = client.delete(
            f"{PREFIX}/assets/{asset['id']}",
            headers=authorization(tokens[role]),
        )
        assert delete_denied.status_code == 403

    assert client.delete(f"/assets/{asset['id']}").status_code == 401
    assert client.delete(
        f"/assets/{asset['id']}",
        headers={"Authorization": "Bearer not-a-valid-token"},
    ).status_code == 401

    deleted = client.delete(
        f"/assets/{asset['id']}", headers=authorization(tokens["admin"])
    )
    assert deleted.status_code == 200
    assert deleted.json["asset_id"] == asset["id"]

    assert client.get(
        f"{PREFIX}/assets/{asset['id']}", headers=authorization(tokens["admin"])
    ).status_code == 404
    history = client.get(
        f"{PREFIX}/assets/{asset['id']}/history",
        headers=authorization(tokens["admin"]),
    )
    assert history.status_code == 200
    assert [entry["action"] for entry in history.json["history"]] == [
        "created",
        "deleted",
    ]
    assert client.get(
        f"/assets/{asset['id']}/history", headers=authorization(tokens["auditor"])
    ).status_code == 403


def test_asset_retrieval_authorization_and_not_found(api):
    asset = create_asset(api)
    client = api["client"]
    tokens = api["tokens"]

    for role in ("admin", "auditor"):
        listed = client.get("/assets", headers=authorization(tokens[role]))
        assert listed.status_code == 200
        assert listed.json[0]["id"] == asset["id"]

    for role in ("analyst", "employee"):
        assert client.get(
            f"{PREFIX}/assets", headers=authorization(tokens[role])
        ).status_code == 403

    for role in ("admin", "analyst", "auditor"):
        fetched = client.get(
            f"/assets/{asset['id']}", headers=authorization(tokens[role])
        )
        assert fetched.status_code == 200
        assert fetched.json["operating_system"] == "Ubuntu 24.04"

    assert client.get(
        f"/assets/{asset['id']}", headers=authorization(tokens["employee"])
    ).status_code == 403
    assert client.get(
        "/assets/999999", headers=authorization(tokens["admin"])
    ).status_code == 404


def test_asset_search_supports_all_required_filters_and_roles(api):
    alpha = create_asset(
        api,
        name="Alpha Server",
        asset_type="Server",
        ip_address="198.51.100.21",
        department="Engineering",
        criticality="High",
    )
    beta = create_asset(
        api,
        name="Beta Database",
        asset_type="Database",
        ip_address="198.51.100.22",
        department="Platform",
        criticality="Critical",
    )
    gamma = create_asset(
        api,
        name="Gamma Workstation",
        asset_type="Workstation",
        ip_address="198.51.100.23",
        department="Security",
        criticality="Low",
    )
    client = api["client"]
    tokens = api["tokens"]

    scenarios = (
        ({"name": "Alpha"}, alpha["id"]),
        ({"asset_type": "Database"}, beta["id"]),
        ({"ip_address": "198.51.100.23"}, gamma["id"]),
        ({"department": "Platform"}, beta["id"]),
        ({"criticality": "Critical"}, beta["id"]),
    )
    for query, expected_id in scenarios:
        response = client.get(
            f"{PREFIX}/assets/search",
            headers=authorization(tokens["admin"]),
            query_string=query,
        )
        assert response.status_code == 200
        assert [asset["id"] for asset in response.json] == [expected_id]

    for role in ("analyst", "auditor"):
        response = client.get(
            "/assets/search",
            headers=authorization(tokens[role]),
            query_string={"name": "Alpha"},
        )
        assert response.status_code == 200

    assert client.get(
        "/assets/search",
        headers=authorization(tokens["employee"]),
        query_string={"name": "Alpha"},
    ).status_code == 403
    assert client.get(
        "/assets/search", headers=authorization(tokens["admin"])
    ).status_code == 400
    assert client.get(
        "/assets/search",
        headers=authorization(tokens["admin"]),
        query_string={"criticality": "Urgent"},
    ).status_code == 400
    assert client.get(
        "/assets/search",
        headers=authorization(tokens["admin"]),
        query_string={"ip_address": "not-an-ip"},
    ).status_code == 400
