"""Service 1 contract/security matrices; all state is process-local SQLite."""

from datetime import datetime, timedelta, timezone
import os
import secrets
from pathlib import Path
import subprocess
import sys

import jwt as pyjwt
import pytest
from flask_jwt_extended import create_access_token, create_refresh_token, decode_token
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

os.environ["SQLALCHEMY_DATABASE_URI"] = "sqlite://"
os.environ["JWT_SECRET_KEY"] = secrets.token_urlsafe(32)

from app import (app, db, User, Asset, AssetHistory, AuditLog, USER_PERMISSIONS, USER_ROLES,
                 ROLE_SECURITY_ADMINISTRATOR as ADMIN,
                 ROLE_SECURITY_ANALYST as ANALYST,
                 ROLE_REGULAR_EMPLOYEE as EMPLOYEE, ROLE_AUDITOR as AUDITOR)

PREFIX = "/Fatima-Bazzoun-Zeina"
ROLE_KEYS = {"admin": ADMIN, "analyst": ANALYST, "employee": EMPLOYEE, "auditor": AUDITOR}


@pytest.fixture(scope="module")
def passwords_and_hashes():
    # Reuse test-only hashes to keep a large matrix fast without weakening the
    # production hashing algorithm. Each test still gets a fresh database.
    passwords = {key: secrets.token_urlsafe(24) for key in (*ROLE_KEYS, "other")}
    hashes = {key: generate_password_hash(value) for key, value in passwords.items()}
    return passwords, hashes


@pytest.fixture()
def api(passwords_and_hashes):
    passwords, hashes = passwords_and_hashes
    app.config["TESTING"] = True
    with app.app_context():
        assert db.engine.url.database in (None, "", ":memory:")
        db.drop_all()
        db.create_all()
        users = {}
        for key in (*ROLE_KEYS, "other"):
            users[key] = User(
                full_name=f"Test {key}", username=f"{key}_identity",
                email=f"{key}@identity.example.test", password_hash=hashes[key],
                department="Identity Test", role=ROLE_KEYS.get(key, EMPLOYEE),
                account_status="Active",
            )
        db.session.add_all(users.values())
        db.session.commit()
        ids = {key: user.id for key, user in users.items()}
        tokens = {key: create_access_token(identity=str(user.id))
                  for key, user in users.items()}
    yield {"client": app.test_client(), "ids": ids, "tokens": tokens,
           "passwords": passwords, "hashes": hashes}
    with app.app_context():
        db.session.remove()
        db.drop_all()


def headers(api, role):
    return {"Authorization": f"Bearer {api['tokens'][role]}"}


def payload(**changes):
    value = {
        "full_name": "Disposable Identity User", "username": "disposable_identity",
        "email": "disposable+identity@example.test", "password": secrets.token_urlsafe(24),
        "department": "Security", "role": EMPLOYEE,
    }
    value.update(changes)
    return value


# Each entry covers one protected method/endpoint. Target is a distinct user.
OPERATIONS = (
    ("put", "/users/{other}", {"department": "Updated"}, {"admin": 200, "employee": 403}),
    ("delete", "/users/{other}", None, {"admin": 200}),
    ("get", "/users", None, {"admin": 200, "auditor": 200}),
    ("get", "/users/other_identity", None, {"admin": 200, "auditor": 200}),
    ("get", "/roles", None, {"admin": 200, "auditor": 200}),
    ("get", "/users/{other}/role", None, {"admin": 200, "auditor": 200}),
    ("post", "/users/{other}/role", {"role": ANALYST}, {"admin": 200}),
    ("put", "/users/{other}/role", {"role": AUDITOR}, {"admin": 200}),
    ("delete", "/users/{other}/role", None, {"admin": 200}),
)


def send_operation(api, operation, *, role="admin", token_headers=None):
    method, path, body, _statuses = operation
    if method == "delete" and path.endswith("/role"):
        with app.app_context():
            db.session.get(User, api["ids"]["other"]).role = ANALYST
            db.session.commit()
    url = PREFIX + path.format(other=api["ids"]["other"])
    options = {"headers": headers(api, role) if token_headers is None else token_headers}
    if body is not None:
        options["json"] = body
    return getattr(api["client"], method)(url, **options)


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("role", ROLE_KEYS)
def test_every_protected_endpoint_role_matrix(api, operation, role):
    response = send_operation(api, operation, role=role)
    expected = operation[3].get(role, 403)
    assert response.status_code == expected, response.json
    if expected >= 400:
        assert isinstance(response.json["error"], str)
        with app.app_context():
            target = db.session.get(User, api["ids"]["other"])
            assert target is not None
            assert target.department == "Identity Test"


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("failure", (
    "missing", "malformed", "expired", "wrong-signature", "non-integer-subject",
    "non-string-subject", "missing-user", "bad-binding", "unicode-binding",
))
def test_every_protected_endpoint_rejects_invalid_jwt(api, operation, failure):
    with app.app_context():
        if failure == "missing":
            auth = {}
        elif failure == "malformed":
            auth = {"Authorization": "Bearer definitely.invalid.jwt"}
        else:
            identity = str(api["ids"]["admin"])
            kwargs = {}
            if failure == "expired":
                kwargs["expires_delta"] = timedelta(seconds=-1)
            elif failure == "non-integer-subject":
                identity = "invalid-subject"
            elif failure == "non-string-subject":
                identity = api["ids"]["admin"]
            elif failure == "missing-user":
                identity = "999999"
            elif failure == "bad-binding":
                kwargs["additional_claims"] = {"account_binding": "invalid-binding"}
            elif failure == "unicode-binding":
                kwargs["additional_claims"] = {"account_binding": "\u00e9"}
            token = create_access_token(identity=identity, **kwargs)
            if failure == "wrong-signature":
                data = pyjwt.decode(token, options={"verify_signature": False})
                token = pyjwt.encode(data, secrets.token_urlsafe(32), algorithm="HS256")
            auth = {"Authorization": f"Bearer {token}"}
    response = send_operation(api, operation, token_headers=auth)
    assert response.status_code == 401, response.json
    assert isinstance(response.json["error"], str)


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("status", ("Inactive", "Suspended"))
@pytest.mark.parametrize("role", ROLE_KEYS)
def test_every_protected_endpoint_checks_current_account_status(api, operation, status, role):
    with app.app_context():
        db.session.get(User, api["ids"][role]).account_status = status
        db.session.commit()
    response = send_operation(api, operation, role=role)
    assert response.status_code == 401, response.json


@pytest.mark.parametrize("role", ROLE_KEYS)
@pytest.mark.parametrize("identifier", ("username", "email"))
@pytest.mark.parametrize("status", ("Active", "Inactive", "Suspended"))
def test_login_matrix_and_timestamp_behavior(api, role, identifier, status):
    with app.app_context():
        user = db.session.get(User, api["ids"][role])
        user.account_status = status
        user.last_login_at = None
        db.session.commit()
        identifier_value = getattr(user, identifier).upper()
        created_at = user.created_at
    response = api["client"].post(PREFIX + "/users/login", json={
        identifier: identifier_value, "password": api["passwords"][role],
    })
    assert response.status_code == (200 if status == "Active" else 401)
    with app.app_context():
        user = db.session.get(User, api["ids"][role])
        assert user.created_at == created_at
        assert (user.last_login_at is not None) == (status == "Active")
        if status == "Active":
            decoded = decode_token(response.json["access_token"])
            assert decoded["sub"] == str(user.id)
            assert decoded["exp"] - decoded["iat"] == 8 * 60 * 60
            assert "password_hash" not in decoded
            assert response.json["role"] == ROLE_KEYS[role]


@pytest.mark.parametrize("caller", (None, *ROLE_KEYS))
@pytest.mark.parametrize("new_role", USER_ROLES)
def test_registration_authorization_matrix(api, caller, new_role):
    response = api["client"].post(PREFIX + "/users/register", json=payload(role=new_role),
                                 headers={} if caller is None else headers(api, caller))
    allowed = caller == "admin" or (caller in (None, "employee") and new_role == EMPLOYEE)
    assert response.status_code == (201 if allowed else 403), response.json
    with app.app_context():
        assert db.session.execute(db.select(db.func.count()).select_from(User)).scalar() == 5 + int(allowed)


@pytest.mark.parametrize("role", ROLE_KEYS)
@pytest.mark.parametrize("status", ("Inactive", "Suspended"))
def test_registration_rejects_inactive_supplied_identity(api, role, status):
    with app.app_context():
        db.session.get(User, api["ids"][role]).account_status = status
        db.session.commit()
    response = api["client"].post(PREFIX + "/users/register", headers=headers(api, role), json=payload())
    assert response.status_code == 401


@pytest.mark.parametrize("field", ("full_name", "username", "email", "password", "department", "role"))
@pytest.mark.parametrize("bad", (None, "", "   ", 123, [], {}))
def test_registration_required_field_types(api, field, bad):
    response = api["client"].post(PREFIX + "/users/register", json=payload(**{field: bad}))
    assert response.status_code == 400


@pytest.mark.parametrize("changes", (
    {"email": "bad"}, {"email": "a@b..test"}, {"email": "a@-domain.test"},
    {"email": ".a@example.test"}, {"email": "a..b@example.test"},
    {"username": "ab"}, {"username": "has spaces"}, {"username": "a" * 81},
    {"full_name": "a" * 101}, {"department": "a" * 101}, {"full_name": "Name\x00"},
    {"password": "short"}, {"password": "a" * 1025}, {"role": "Unknown"},
    {"account_status": "Active"}, {"password_hash": "pretend-hash"},
    {"created_at": "2020-01-01"}, {"last_login_at": "2020-01-01"},
))
def test_registration_validation_boundaries(api, changes):
    response = api["client"].post(PREFIX + "/users/register", json=payload(**changes))
    assert response.status_code == 400


@pytest.mark.parametrize("field", ("username", "email"))
def test_registration_uniqueness_is_case_insensitive_and_atomic(api, field):
    with app.app_context():
        existing = db.session.get(User, api["ids"]["employee"])
        conflict = getattr(existing, field).upper()
    response = api["client"].post(PREFIX + "/users/register", json=payload(**{field: conflict}))
    assert response.status_code == 409
    # Verify the database constraint independently of the HTTP pre-check.
    with app.app_context():
        row = User(full_name="Direct Insert", username="unique_direct", email="unique.direct@example.test",
                   department="Test", role=EMPLOYEE, password_hash=api["hashes"]["other"])
        setattr(row, field, conflict)
        db.session.add(row)
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()


@pytest.mark.parametrize("body", (
    {}, {"username": ""}, {"username": 1, "password": "value"},
    {"username": "admin_identity", "password": None},
    {"username": "admin_identity", "email": "admin@identity.example.test", "password": "value"},
    {"username": "admin_identity", "password": "value", "role": ADMIN},
    {"username": "x" * 121, "password": "value"},
    {"username": "admin_identity", "password": "x" * 1025},
))
def test_login_invalid_input(api, body):
    response = api["client"].post(PREFIX + "/users/login", json=body)
    assert response.status_code == 400


@pytest.mark.parametrize("username", ("admin_identity", "missing_identity", "' OR 1=1 --"))
def test_failed_login_is_generic_and_does_not_update_activity(api, username):
    response = api["client"].post(PREFIX + "/users/login", json={
        "username": username, "password": secrets.token_urlsafe(24),
    })
    assert response.status_code == 401
    assert response.json == {"error": "Invalid credentials"}
    with app.app_context():
        assert db.session.get(User, api["ids"]["admin"]).last_login_at is None


@pytest.mark.parametrize("path,method", (
    ("/users/register", "post"), ("/users/login", "post"),
    ("/users/{other}", "put"), ("/users/{other}/role", "post"),
    ("/users/{other}/role", "put"),
))
@pytest.mark.parametrize("raw", ("{broken", "[]", "null", '"text"', "123"))
def test_json_shape_errors_are_consistent(api, path, method, raw):
    response = getattr(api["client"], method)(PREFIX + path.format(other=api["ids"]["other"]),
        headers=headers(api, "admin"), data=raw, content_type="application/json")
    assert response.status_code == 400
    assert isinstance(response.json["error"], str)


@pytest.mark.parametrize("field", ("full_name", "email", "department"))
@pytest.mark.parametrize("bad", (None, "", " ", 1, [], "text\x00"))
def test_update_rejects_bad_profile_values(api, field, bad):
    response = api["client"].put(PREFIX + f"/users/{api['ids']['other']}",
                               headers=headers(api, "admin"), json={field: bad})
    assert response.status_code == 400


@pytest.mark.parametrize("field", ("role", "username", "password", "password_hash", "account_status", "created_at", "last_login_at", "id"))
def test_update_cannot_mutate_protected_fields(api, field):
    response = api["client"].put(PREFIX + f"/users/{api['ids']['employee']}",
        headers=headers(api, "employee"), json={field: "unexpected-value"})
    assert response.status_code == 400


def test_registration_dates_hashes_and_safe_user_output(api):
    body = payload()
    response = api["client"].post(PREFIX + "/users/register", json=body)
    assert response.status_code == 201
    assert response.json["created_at"].endswith("Z")
    assert response.json["last_login_at"] is None
    with app.app_context():
        user = db.session.get(User, response.json["user_id"])
        assert user.password_hash != body["password"]
        assert check_password_hash(user.password_hash, body["password"])
    for method, path in (("get", "/users"), ("get", "/users/disposable_identity")):
        response = getattr(api["client"], method)(PREFIX + path, headers=headers(api, "admin"))
        assert "password_hash" not in response.get_data(as_text=True)
        assert body["password"] not in response.get_data(as_text=True)


def test_registration_rolls_back_until_audit_storage_recovers(api):
    body = payload()
    with app.app_context():
        with db.engine.begin() as connection:
            connection.exec_driver_sql("""
                CREATE TRIGGER fail_registration_audit
                BEFORE INSERT ON audit_log
                BEGIN
                    SELECT RAISE(ABORT, 'isolated audit storage failure');
                END
            """)

    try:
        response = api["client"].post(PREFIX + "/users/register", json=body)
        assert response.status_code == 503
        assert response.json == {"error": "Security audit logging unavailable; operation was not completed"}
        with app.app_context():
            assert db.session.scalar(db.select(User).filter_by(username=body["username"])) is None
            assert db.session.scalar(db.select(AuditLog)) is None
    finally:
        with app.app_context():
            with db.engine.begin() as connection:
                connection.exec_driver_sql("DROP TRIGGER fail_registration_audit")

    retry = api["client"].post(PREFIX + "/users/register", json=body)
    assert retry.status_code == 201
    with app.app_context():
        user = db.session.get(User, retry.json["user_id"])
        assert user.username == body["username"]
        event = db.session.execute(db.select(AuditLog)).scalar_one()
        assert event.action == "USER_CREATED"


def test_employee_own_access_and_unknown_dates_remain_unknown(api):
    own = api["ids"]["employee"]
    with app.app_context():
        user = db.session.get(User, own)
        user.created_at = None
        db.session.commit()
    for path in ("/users/EMPLOYEE_IDENTITY", f"/users/{own}/role"):
        response = api["client"].get(PREFIX + path, headers=headers(api, "employee"))
        assert response.status_code == 200
    response = api["client"].put(PREFIX + f"/users/{own}", headers=headers(api, "employee"),
                               json={"email": " Own+Update@Example.Test ", "department": " New Department "})
    assert response.status_code == 200
    assert response.json["user"]["email"] == "own+update@example.test"
    assert response.json["user"]["created_at"] is None
    assert response.json["user"]["username"] == "employee_identity"


@pytest.mark.parametrize("method,path,body", (
    ("get", "/users/missing_username", None), ("put", "/users/999999", {"department": "Test"}),
    ("delete", "/users/999999", None), ("get", "/users/999999/role", None),
    ("post", "/users/999999/role", {"role": ANALYST}),
    ("put", "/users/999999/role", {"role": AUDITOR}), ("delete", "/users/999999/role", None),
))
def test_missing_resources(api, method, path, body):
    kwargs = {"headers": headers(api, "admin")}
    if body is not None:
        kwargs["json"] = body
    response = getattr(api["client"], method)(PREFIX + path, **kwargs)
    assert response.status_code == 404
    assert response.json == {"error": "User not found"}


def test_roles_catalog_and_full_assign_update_remove_lifecycle(api):
    catalog = api["client"].get(PREFIX + "/roles", headers=headers(api, "auditor"))
    assert catalog.status_code == 200
    assert {item["name"] for item in catalog.json["roles"]} == set(USER_ROLES)
    for item in catalog.json["roles"]:
        assert item["permissions"] == list(USER_PERMISSIONS[item["name"]])
    target = api["ids"]["other"]
    url = PREFIX + f"/users/{target}/role"
    assigned = api["client"].post(url, headers=headers(api, "admin"), json={"role": ANALYST})
    assert assigned.status_code == 200
    assert assigned.json["previous_role"] == EMPLOYEE
    assert assigned.json["role"] == ANALYST
    assert api["client"].post(url, headers=headers(api, "admin"), json={"role": AUDITOR}).status_code == 409
    assert api["client"].put(url, headers=headers(api, "admin"), json={"role": AUDITOR}).status_code == 200
    removed = api["client"].delete(url, headers=headers(api, "admin"))
    assert removed.status_code == 200
    assert removed.json["role"] == EMPLOYEE
    assert api["client"].delete(url, headers=headers(api, "admin")).status_code == 400


@pytest.mark.parametrize("method", ("post", "put"))
@pytest.mark.parametrize("body", ({}, {"role": "Unknown"}, {"role": None}, {"role": 4}, {"role": []}, {"role": ANALYST, "department": "No"}))
def test_role_payload_validation(api, method, body):
    response = getattr(api["client"], method)(PREFIX + f"/users/{api['ids']['other']}/role",
                                            headers=headers(api, "admin"), json=body)
    assert response.status_code == 400


def test_noop_profile_or_role_update_and_role_delete_body(api):
    url = PREFIX + f"/users/{api['ids']['other']}"
    auth = headers(api, "admin")
    assert api["client"].put(url, headers=auth, json={}).status_code == 400
    assert api["client"].put(url, headers=auth, json={"department": "Identity Test"}).status_code == 400
    assert api["client"].put(url + "/role", headers=auth, json={"role": EMPLOYEE}).status_code == 400
    assert api["client"].delete(url + "/role", headers=auth, json={"role": ANALYST}).status_code == 400


@pytest.mark.parametrize("method,body", (("put", {"role": EMPLOYEE}), ("delete", None)))
def test_last_administrator_cannot_be_demoted(api, method, body):
    kwargs = {"headers": headers(api, "admin")}
    if body is not None:
        kwargs["json"] = body
    response = getattr(api["client"], method)(PREFIX + f"/users/{api['ids']['admin']}/role", **kwargs)
    assert response.status_code == 409
    with app.app_context():
        assert db.session.get(User, api["ids"]["admin"]).role == ADMIN


def test_self_deletion_denied_and_role_change_takes_effect_with_existing_jwt(api):
    admin_id = api["ids"]["admin"]
    assert api["client"].delete(PREFIX + f"/users/{admin_id}", headers=headers(api, "admin")).status_code == 400
    other_id = api["ids"]["other"]
    url = PREFIX + f"/users/{other_id}/role"
    assert api["client"].put(url, headers=headers(api, "admin"), json={"role": ADMIN}).status_code == 200
    # With two administrators, a self-demotion is permitted. The unchanged
    # original JWT must immediately lose administrator access in both services.
    response = api["client"].delete(PREFIX + f"/users/{admin_id}/role", headers=headers(api, "admin"))
    assert response.status_code == 200
    assert api["client"].get(PREFIX + "/users", headers=headers(api, "admin")).status_code == 403
    assert api["client"].get(PREFIX + "/assets", headers=headers(api, "admin")).status_code == 403
    assert api["client"].get(PREFIX + "/users", headers=headers(api, "other")).status_code == 200


def test_history_actor_and_owned_asset_block_user_deletion_without_cascade(api):
    target = api["ids"]["other"]
    with app.app_context():
        asset = Asset(name="Referenced Asset", asset_type="Server", ip_address="192.0.2.50",
                      department="IT", owner="Test other", owner_id=target, criticality="High")
        db.session.add(asset)
        db.session.flush()
        db.session.add(AssetHistory(asset_id=asset.id, action="created", user_id=target, changes="{}"))
        db.session.commit()
        asset_id = asset.id
    url = PREFIX + f"/users/{target}"
    assert api["client"].delete(url, headers=headers(api, "admin")).status_code == 409
    with app.app_context():
        db.session.get(Asset, asset_id).owner_id = api["ids"]["admin"]
        db.session.commit()
    blocked = api["client"].delete(url, headers=headers(api, "admin"))
    assert blocked.status_code == 409
    assert "history" in blocked.json["error"]
    with app.app_context():
        assert db.session.get(Asset, asset_id) is not None
        assert db.session.get(User, target) is not None
        assert db.session.execute(db.select(db.func.count()).select_from(AssetHistory)).scalar() == 1
        assert db.session.execute(db.text("PRAGMA foreign_key_check")).all() == []


def test_new_login_token_cannot_authenticate_a_reused_deleted_user_id(api):
    target = api["ids"]["other"]
    old_token = api["tokens"]["other"]
    assert api["client"].delete(PREFIX + f"/users/{target}", headers=headers(api, "admin")).status_code == 200
    response = api["client"].post(PREFIX + "/users/register", json=payload(username="replacement_identity"))
    assert response.status_code == 201
    assert response.json["user_id"] == target  # SQLite may reuse the maximum ID.
    auth = {"Authorization": f"Bearer {old_token}"}
    assert api["client"].get(PREFIX + "/users/replacement_identity", headers=auth).status_code == 401
    assert api["client"].get(PREFIX + f"/assets/999999", headers=auth).status_code == 401


@pytest.mark.parametrize("failure", ("malformed", "expired", "deleted", "invalid-subject"))
def test_optional_registration_jwt_is_still_verified(api, failure):
    with app.app_context():
        if failure == "malformed":
            token = "not-a-valid-jwt"
        elif failure == "expired":
            token = create_access_token(identity=str(api["ids"]["employee"]), expires_delta=timedelta(seconds=-1))
        elif failure == "invalid-subject":
            token = create_access_token(identity="not-integer")
        else:
            token = api["tokens"]["other"]
            db.session.execute(db.delete(User).where(User.id == api["ids"]["other"]))
            db.session.commit()
    response = api["client"].post(PREFIX + "/users/register", json=payload(),
                                  headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401


@pytest.mark.parametrize("method", ("post", "put"))
@pytest.mark.parametrize("new_role", USER_ROLES)
def test_administrator_can_assign_each_supported_role(api, method, new_role):
    if method == "put":
        with app.app_context():
            db.session.get(User, api["ids"]["other"]).role = ANALYST
            db.session.commit()
    response = getattr(api["client"], method)(PREFIX + f"/users/{api['ids']['other']}/role",
                                            headers=headers(api, "admin"), json={"role": new_role})
    previous_role = EMPLOYEE if method == "post" else ANALYST
    assert response.status_code == (400 if new_role == previous_role else 200)


@pytest.mark.parametrize("field,bad", (
    ("email", "a@b..test"), ("email", "a@-domain.test"),
    ("full_name", "N" * 101), ("email", "a" * 110 + "@example.test"),
    ("department", "D" * 101),
))
def test_profile_lengths_and_email_structure(api, field, bad):
    response = api["client"].put(PREFIX + f"/users/{api['ids']['other']}",
                                headers=headers(api, "admin"), json={field: bad})
    assert response.status_code == 400


@pytest.mark.parametrize("method,path", (("post", "/users/register"), ("post", "/users/login"),
    ("put", "/users/{other}"), ("post", "/users/{other}/role"), ("put", "/users/{other}/role")))
def test_wrong_content_type_is_a_json_error(api, method, path):
    response = getattr(api["client"], method)(PREFIX + path.format(other=api["ids"]["other"]),
        headers=headers(api, "admin"), data='{"department":"Example"}', content_type="text/plain")
    assert response.status_code == 400


def test_update_conflict_rolls_back_all_profile_fields(api):
    response = api["client"].put(PREFIX + f"/users/{api['ids']['other']}", headers=headers(api, "admin"),
        json={"full_name": "Must Not Save", "email": "EMPLOYEE@IDENTITY.EXAMPLE.TEST"})
    assert response.status_code == 409
    with app.app_context():
        user = db.session.get(User, api["ids"]["other"])
        assert user.full_name == "Test other"
        assert user.email == "other@identity.example.test"


def test_legacy_jwt_remains_compatible_until_expiration(api):
    # Existing valid eight-hour tokens have no account_binding claim. Keep
    # compatibility explicit rather than silently forcing a credentials reset.
    with app.app_context():
        token = create_access_token(identity=str(api["ids"]["admin"]))
        data = decode_token(token)
        data.pop("account_binding")
        token = pyjwt.encode(data, app.config["JWT_SECRET_KEY"], algorithm="HS256")
    assert api["client"].get(PREFIX + "/users", headers={"Authorization": f"Bearer {token}"}).status_code == 200


@pytest.mark.parametrize("operation", OPERATIONS)
def test_refresh_token_is_not_an_access_token(api, operation):
    with app.app_context():
        token = create_refresh_token(identity=str(api["ids"]["admin"]))
    response = send_operation(api, operation, token_headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401


def test_user_delete_rolls_back_an_additional_restrictive_reference(api):
    # An isolated generic table verifies the error path without implementing
    # or claiming an Incident/Log/other teammate service.
    with app.app_context():
        db.session.execute(db.text("CREATE TABLE _test_user_reference (user_id INTEGER REFERENCES user(id) ON DELETE RESTRICT)"))
        db.session.execute(db.text("INSERT INTO _test_user_reference(user_id) VALUES (:id)"), {"id": api["ids"]["other"]})
        db.session.commit()
    try:
        response = api["client"].delete(PREFIX + f"/users/{api['ids']['other']}", headers=headers(api, "admin"))
        assert response.status_code == 409
        with app.app_context():
            assert db.session.get(User, api["ids"]["other"]) is not None
            assert db.session.execute(db.text("SELECT COUNT(*) FROM _test_user_reference")).scalar() == 1
    finally:
        with app.app_context():
            db.session.execute(db.text("DROP TABLE _test_user_reference"))
            db.session.commit()


def test_concurrent_self_demotions_preserve_an_active_administrator(tmp_path):
    # Use a separate process/file so the main suite's Flask SQLAlchemy binding
    # remains in memory and is never redirected towards the live database.
    script = '''
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import secrets
import app as module
from flask_jwt_extended import create_access_token
from werkzeug.security import generate_password_hash
app, db, User = module.app, module.db, module.User
app.config['TESTING'] = True
with app.app_context():
    db.create_all()
    password_hash = generate_password_hash(secrets.token_urlsafe(24))
    users = [User(full_name='Concurrent Admin', username=f'concurrent_{i}',
                  email=f'concurrent.{i}@example.test', department='Test',
                  password_hash=password_hash, role='Security Administrator', account_status='Active')
             for i in range(2)]
    db.session.add_all(users)
    db.session.commit()
    identities = [(user.id, create_access_token(identity=str(user.id))) for user in users]
barrier = Barrier(2)
original = module.change_user_role
def coordinated(user_id, operation):
    barrier.wait(timeout=10)
    return original(user_id, operation)
module.change_user_role = coordinated
def demote(identity):
    user_id, token = identity
    with app.test_client() as client:
        return client.delete(f'/Fatima-Bazzoun-Zeina/users/{user_id}/role',
                             headers={'Authorization': 'Bearer ' + token}).status_code
with ThreadPoolExecutor(max_workers=2) as pool:
    statuses = list(pool.map(demote, identities))
assert sorted(statuses) == [200, 409], statuses
with app.app_context():
    assert module.active_administrator_count() == 1
print('Concurrent demotion invariant verified')
'''
    environment = dict(os.environ)
    environment["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + (tmp_path / "concurrent.db").as_posix()
    environment["JWT_SECRET_KEY"] = secrets.token_urlsafe(32)
    result = subprocess.run([sys.executable, "-c", script], env=environment,
                            cwd=Path(__file__).resolve().parents[1],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
