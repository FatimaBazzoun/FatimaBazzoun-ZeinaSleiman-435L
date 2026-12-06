"""Pytest suite - Service 1: Users and Identity Management. Author: Zeina Sleiman"""
from datetime import datetime, timedelta, timezone

import jwt
import pytest

import config
from app.auth import audit, current_user
from app.errors import APIError
from app.extensions import db
from app.models import AuditLog, User
from app.validators import (clean_string, require_fields, validate_choice, validate_email,
                            validate_password, validate_username)
from tests.conftest import PASSWORD, TEST_KEY

NEW_USER = {"full_name": "Nour Haddad", "username": "nour", "email": "Nour@Example.com",
            "password": "Str0ngPass", "department": "IT", "role": "Regular User"}


# ---- unit tests: validation rules ------------------------------------------
@pytest.mark.parametrize("value", ["a@b.co", "first.last+tag@mail.example.org"])
def test_validate_email_accepts_valid_and_lowercases(value):
    assert validate_email("  " + value.upper()) == value.lower()


@pytest.mark.parametrize("value", ["plain", "a@b", "@b.com", "a b@c.com", ""])
def test_validate_email_rejects_invalid(value):
    with pytest.raises(APIError) as error:
        validate_email(value)
    assert error.value.status_code == 400


@pytest.mark.parametrize("password,missing", [
    ("Sh0rt", "at least 8 characters"), ("alllowercase1", "one uppercase letter"),
    ("ALLUPPERCASE1", "one lowercase letter"), ("NoDigitsHere", "one digit")])
def test_validate_password_reports_each_missing_rule(password, missing):
    with pytest.raises(APIError) as error:
        validate_password(password)
    assert missing in error.value.details["password_must_contain"]


def test_validate_password_boundary_of_eight_characters():
    assert validate_password("Abcdefg1") == "Abcdefg1"
    with pytest.raises(APIError):
        validate_password("Abcdef1")
    with pytest.raises(APIError, match="must be a string"):
        validate_password(12345678)


@pytest.mark.parametrize("name", ["ab", "x" * 31, "has space", "semi;colon"])
def test_validate_username_rejects_bad_names(name):
    with pytest.raises(APIError):
        validate_username(name)


def test_validate_username_boundaries():
    assert validate_username("abc") == "abc"
    assert validate_username("a" * 30) == "a" * 30


def test_require_fields_lists_all_missing_fields():
    with pytest.raises(APIError) as error:
        require_fields({"a": "  ", "b": None, "c": "ok"}, ["a", "b", "c", "d"])
    assert error.value.details == {"missing_fields": ["a", "b", "d"]}


def test_clean_string_and_choice_rules():
    assert clean_string("  x  ", "f") == "x"
    assert clean_string(None, "f") is None
    assert validate_choice("auditor", "role", ("Auditor",)) == "Auditor"
    with pytest.raises(APIError, match="at most 3"):
        clean_string("abcd", "f", 3)
    with pytest.raises(APIError, match="must be a string"):
        clean_string(5, "f")
    with pytest.raises(APIError, match="Invalid value"):
        validate_choice("root", "role", ("Auditor",))


def test_password_is_stored_as_bcrypt_hash(app):
    user = User(full_name="T", username="t", email="t@t.io", department="IT")
    user.set_password("Secret123")
    assert user.password_hash != "Secret123" and user.password_hash.startswith("$2")
    assert user.check_password("Secret123") and not user.check_password("secret123")
    assert "password_hash" not in user.to_dict()


# ---- registration ----------------------------------------------------------
def test_register_success_returns_201_without_password(client):
    response = client.post("/users/register", json=NEW_USER)
    assert response.status_code == 201
    user = response.get_json()["user"]
    assert user["email"] == "nour@example.com" and user["role"] == "Regular User"
    assert "password" not in user and "password_hash" not in user


@pytest.mark.parametrize("change,status", [
    ({"email": "not-an-email"}, 400), ({"password": "weak"}, 400), ({"role": "Root"}, 400),
    ({"username": "admin"}, 409), ({"email": "ADMIN@sirms.test"}, 409)])
def test_register_rejects_invalid_or_duplicate(client, change, status):
    response = client.post("/users/register", json={**NEW_USER, **change})
    assert response.status_code == status
    assert response.get_json()["status"] == "error"


def test_register_missing_fields_and_bad_bodies_return_400(client):
    response = client.post("/users/register", json={"username": "x"})
    assert response.status_code == 400
    assert "password" in response.get_json()["details"]["missing_fields"]
    assert client.post("/users/register", data="text", content_type="text/plain").status_code == 400
    assert client.post("/users/register", data="{bad", content_type="application/json").status_code == 400
    assert client.post("/users/register", json={}).status_code == 400
    assert client.post("/users/register", json=[1, 2]).status_code == 400


def test_privileged_role_needs_admin(client, auth):
    analyst = {**NEW_USER, "role": "Security Analyst"}
    assert client.post("/users/register", json=analyst).status_code == 403
    assert client.post("/users/register", json=analyst, headers=auth("user1")).status_code == 403
    assert client.post("/users/register", json=analyst, headers=auth("admin")).status_code == 201


# ---- login and tokens ------------------------------------------------------
def test_login_success_by_username_and_email(client, app):
    for identifier in ("admin", "ADMIN@sirms.test"):
        response = client.post("/users/login", json={"username": identifier, "password": PASSWORD})
        assert response.status_code == 200
        body = response.get_json()
        assert body["token_type"] == "Bearer"
        assert jwt.decode(body["token"], TEST_KEY, algorithms=["HS256"])["role"] == "Security Administrator"
    assert db.session.get(User, 1).last_login_date is not None


def test_login_failures_use_correct_codes_and_are_audited(client, app):
    assert client.post("/users/login", json={"username": "admin"}).status_code == 400
    wrong = client.post("/users/login", json={"username": "admin", "password": "Wrong123"})
    unknown = client.post("/users/login", json={"username": "ghost", "password": "Wrong123"})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.get_json()["message"] == unknown.get_json()["message"]      # no user enumeration
    assert client.post("/users/login", json={"username": "suspended1", "password": PASSWORD}).status_code == 403
    actions = [log.action_performed for log in AuditLog.query.all()]
    assert actions.count("LOGIN_FAILED") == 2 and "LOGIN_BLOCKED" in actions


def test_missing_bad_and_expired_tokens_return_401(client, app):
    assert client.get("/users").status_code == 401
    assert client.get("/users", headers={"Authorization": "Token abc"}).status_code == 401
    assert client.get("/users", headers={"Authorization": "Bearer not.a.jwt"}).status_code == 401
    past = datetime.now(timezone.utc) - timedelta(hours=1)
    expired = jwt.encode({"sub": "1", "exp": past}, TEST_KEY, algorithm="HS256")
    response = client.get("/users", headers={"Authorization": f"Bearer {expired}"})
    assert response.status_code == 401 and "expired" in response.get_json()["message"]
    other_key = jwt.encode({"sub": "1"}, "another-key-" + "z" * 32, algorithm="HS256")
    assert client.get("/users", headers={"Authorization": f"Bearer {other_key}"}).status_code == 401


def test_current_user_raises_for_deleted_and_suspended_accounts(app):
    ghost = jwt.encode({"sub": "999"}, TEST_KEY, algorithm="HS256")
    with app.test_request_context(headers={"Authorization": f"Bearer {ghost}"}):
        with pytest.raises(APIError) as error:
            current_user()
        assert error.value.status_code == 401
    suspended = jwt.encode({"sub": "5"}, TEST_KEY, algorithm="HS256")
    with app.test_request_context(headers={"Authorization": f"Bearer {suspended}"}):
        with pytest.raises(APIError) as error:
            current_user()
        assert error.value.status_code == 403


# ---- read, update, delete with role rules ----------------------------------
def test_list_users_role_rules(client, auth, app):
    response = client.get("/users", headers=auth("auditor1"))
    assert response.status_code == 200 and response.get_json()["count"] == 7
    assert client.get("/users", headers=auth("user1")).status_code == 403
    assert AuditLog.query.filter_by(action_performed="UNAUTHORIZED_ACCESS").count() == 1


def test_get_user_by_username_rules(client, auth):
    assert client.get("/users/USER1", headers=auth("admin")).get_json()["user"]["username"] == "user1"
    assert client.get("/users/user1", headers=auth("user1")).status_code == 200
    assert client.get("/users/user2", headers=auth("user1")).status_code == 403
    assert client.get("/users/nobody", headers=auth("admin")).status_code == 404


def test_username_lookup_uses_expression_index(app):
    plan = db.session.execute(db.text(
        "EXPLAIN QUERY PLAN SELECT * FROM users WHERE lower(users.username) = 'admin'")).all()
    assert "ix_users_username_lower" in plan[0][3]


def test_update_user_rules(client, auth):
    own = client.put("/users/4", json={"department": "Finance"}, headers=auth("user1"))
    assert own.status_code == 200 and own.get_json()["updated_fields"] == ["department"]
    assert client.put("/users/7", json={"department": "X"}, headers=auth("user1")).status_code == 403
    assert client.put("/users/4", json={"role": "Auditor"}, headers=auth("user1")).status_code == 403
    assert client.put("/users/4", json={"unknown": 1}, headers=auth("admin")).status_code == 400
    assert client.put("/users/4", json={"full_name": "  "}, headers=auth("admin")).status_code == 400
    assert client.put("/users/4", json={"email": "admin@sirms.test"}, headers=auth("admin")).status_code == 409
    assert client.put("/users/999", json={"department": "X"}, headers=auth("admin")).status_code == 404
    promoted = client.put("/users/7", json={"role": "auditor", "account_status": "inactive",
                                            "email": "u2@new.io", "full_name": "User Two"},
                          headers=auth("admin"))
    assert promoted.get_json()["user"]["role"] == "Auditor"
    assert promoted.get_json()["user"]["account_status"] == "Inactive"


def test_delete_user_rules(client, auth, app):
    assert client.delete("/users/7", headers=auth("analyst1")).status_code == 403
    assert client.delete("/users/1", headers=auth("admin")).status_code == 400      # own account
    assert client.delete("/users/4", headers=auth("admin")).status_code == 409      # owns an asset
    assert client.delete("/users/999", headers=auth("admin")).status_code == 404
    audit("TEST", "log that must survive the delete", "Users", user_id=7)
    assert client.delete("/users/7", headers=auth("admin")).status_code == 200
    assert db.session.get(User, 7) is None
    assert AuditLog.query.filter_by(action_performed="TEST").one().user_id is None


# ---- Sprint II: secure configuration and key rotation ----------------------
def test_production_refuses_to_start_without_key():
    with pytest.raises(config.ConfigError, match="SIRMS_SECRET_KEY is not set"):
        config.load_config({"SIRMS_ENV": "production"})


@pytest.mark.parametrize("environ", [
    {"SIRMS_SECRET_KEY": "short"}, {"SIRMS_ENV": "staging"}, {"SIRMS_SERVICES": "users,billing"},
    {"SIRMS_SERVICES": " "}, {"SIRMS_DEPENDENCY_URLS": "no-equals-sign"},
    {"SIRMS_SECRET_KEY": "k" * 32, "SIRMS_SECRET_KEY_PREVIOUS": "short"}])
def test_unsafe_configuration_is_rejected(environ):
    with pytest.raises(config.ConfigError):
        config.load_config(environ)


def test_development_key_is_random_and_summary_hides_secrets():
    first, second = config.load_config({}), config.load_config({})
    assert first["SECRET_KEY"] != second["SECRET_KEY"] and len(first["SECRET_KEY"]) >= 32
    settings = config.load_config({"SIRMS_SECRET_KEY": "k" * 40, "SIRMS_ENV": "production",
                                   "SIRMS_DEPENDENCY_URLS": "users=http://users:5001/health"})
    summary = str(config.safe_summary(settings))
    assert "k" * 40 not in summary and "set (40 chars" in summary
    assert settings["DEPENDENCY_URLS"] == {"users": "http://users:5001/health"}


def test_env_file_is_loaded_but_real_environment_wins(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("# comment\nSIRMS_ENV=production\nSIRMS_SECRET_KEY='from-file'\nbroken line\n")
    environ = {"SIRMS_SECRET_KEY": "from-environment"}
    assert config.load_env_file(str(env_file), environ) is True
    assert environ == {"SIRMS_SECRET_KEY": "from-environment", "SIRMS_ENV": "production"}
    assert config.load_env_file(str(tmp_path / "missing.env"), environ) is False


def test_key_rotation_keeps_old_tokens_valid_until_previous_key_is_removed(client, app, auth):
    old_token = auth("admin")
    app.config.update(SECRET_KEY="rotated-key-" + "n" * 32, SECRET_KEY_PREVIOUS=TEST_KEY)
    assert client.get("/users", headers=old_token).status_code == 200       # grace period
    assert client.get("/users", headers=auth("admin")).status_code == 200   # new key signs new tokens
    app.config["SECRET_KEY_PREVIOUS"] = None
    assert client.get("/users", headers=old_token).status_code == 401       # old key retired
