"""Local-only Service 2 verification; every database is in memory or tmp_path."""
from datetime import timedelta
import os
from pathlib import Path
import secrets
import subprocess
import sys

import jwt as pyjwt
import pytest
from flask_jwt_extended import create_access_token, create_refresh_token, decode_token
from sqlalchemy import event
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

os.environ["SQLALCHEMY_DATABASE_URI"] = "sqlite://"
os.environ["JWT_SECRET_KEY"] = secrets.token_urlsafe(32)
from app import app, db, User, Asset, Department, AssetHistory

PREFIX = "/Fatima-Bazzoun-Zeina"
ROLES = {"admin": "Security Administrator", "analyst": "Security Analyst",
         "auditor": "Auditor", "employee": "Regular Employee/User"}
OPS = {"create": ("post", "/assets", {"admin"}),
       "update": ("put", "/assets/{id}", {"admin"}),
       "delete": ("delete", "/assets/{id}", {"admin"}),
       "list": ("get", "/assets", {"admin", "auditor"}),
       "one": ("get", "/assets/{id}", {"admin", "analyst", "auditor"}),
       "search": ("get", "/assets/search?name=Test", {"admin", "analyst", "auditor"}),
       "history": ("get", "/assets/{id}/history", {"admin"})}


def payload(**overrides):
    result = dict(name="Test Server", asset_type="Server", ip_address="198.51.100.10",
                  department="Security", owner="Test admin", criticality="High")
    result.update(overrides)
    return result


@pytest.fixture
def api():
    app.config["TESTING"] = True
    with app.app_context():
        assert db.engine.url.get_backend_name() == "sqlite"
        assert db.engine.url.database in (None, "", ":memory:")
        db.drop_all()
        db.create_all()
        # Fast hashing only in isolated fixtures, never in production code.
        hashed = generate_password_hash(secrets.token_urlsafe(24), method="pbkdf2:sha256:1")
        users = {key: User(full_name="Test " + key, username="asset_" + key,
                           email=key + "@asset.example.test", department="Security",
                           password_hash=hashed, role=role, account_status="Active")
                 for key, role in ROLES.items()}
        db.session.add_all(users.values())
        db.session.commit()
        ids = {key: user.id for key, user in users.items()}
        tokens = {key: create_access_token(identity=str(user.id)) for key, user in users.items()}
    client = app.test_client()
    headers = {key: {"Authorization": "Bearer " + token} for key, token in tokens.items()}
    response = client.post(PREFIX + "/assets", headers=headers["admin"], json=payload())
    assert response.status_code == 201, response.json
    yield dict(client=client, ids=ids, tokens=tokens, headers=headers, asset=response.json["asset"])
    with app.app_context():
        db.session.remove()
        db.drop_all()


def send(api, operation, role="admin", prefix=PREFIX, headers=None):
    method, path, _ = OPS[operation]
    kwargs = {"headers": api["headers"][role] if headers is None else headers}
    if operation == "create":
        kwargs["json"] = payload(name="Another asset")
    if operation == "update":
        kwargs["json"] = {"name": "Updated asset"}
    return getattr(api["client"], method)(prefix + path.format(id=api["asset"]["id"]), **kwargs)


@pytest.mark.parametrize("prefix", ["", PREFIX])
@pytest.mark.parametrize("operation", OPS)
@pytest.mark.parametrize("role", ROLES)
def test_exact_role_matrix_and_compatible_routes(api, prefix, operation, role):
    response = send(api, operation, role, prefix)
    assert response.status_code == ((201 if operation == "create" else 200)
                                    if role in OPS[operation][2] else 403), response.json


@pytest.mark.parametrize("operation", OPS)
@pytest.mark.parametrize("failure", ["missing", "malformed", "expired", "signature", "deleted", "huge", "refresh"])
def test_jwt_failures(api, operation, failure):
    with app.app_context():
        token = api["tokens"]["admin"]
        if failure == "missing":
            headers = {}
        else:
            if failure == "malformed":
                token = "not-a-jwt"
            elif failure == "expired":
                token = create_access_token(identity=str(api["ids"]["admin"]), expires_delta=timedelta(seconds=-1))
            elif failure == "signature":
                token = pyjwt.encode(decode_token(token), secrets.token_urlsafe(32), algorithm="HS256")
            elif failure == "deleted":
                token = create_access_token(identity="999999")
            elif failure == "huge":
                claims = decode_token(token)
                claims["sub"] = str(2**64)
                claims.pop("account_binding")
                token = pyjwt.encode(claims, app.config["JWT_SECRET_KEY"], algorithm="HS256")
            elif failure == "refresh":
                token = create_refresh_token(identity=str(api["ids"]["admin"]))
            headers = {"Authorization": "Bearer " + token}
    assert send(api, operation, headers=headers).status_code == 401


@pytest.mark.parametrize("status", ["Inactive", "Suspended"])
@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("operation", OPS)
def test_disabled_accounts_cannot_access_any_asset_operation(api, status, role, operation):
    with app.app_context():
        db.session.get(User, api["ids"][role]).account_status = status
        db.session.commit()
    assert send(api, operation, role).status_code == 401


INVALID = [{"name": value} for value in (None, "", " ", 1, True, [], {}, "a" * 101, "bad\nname")]
INVALID += [{field: value} for field, values in {
    "department": (None, "", "a" * 101, "bad\x00department"),
    "owner": (None, "", False, "a" * 101, "bad\towner"),
    "operating_system": ("", [], "a" * 101, "bad\nos"),
    "location": ("", 3, "a" * 101, "bad\nlocation"),
    "asset_type": (None, "Laptop", 1, ""),
    "ip_address": (None, "999.999.0.1", 3, "127.0.0.1/24"),
    "criticality": (None, "Urgent", [], ""),
    "status": (None, "Deleted", True, ""),
    "owner_id": (0, -1, True, "1", 1.5, 999999, 2**64),
}.items() for value in values]
INVALID += [{"id": 999}, {"department_id": 1}, {"password": "not-a-profile-field"}]


@pytest.mark.parametrize("changes", INVALID)
@pytest.mark.parametrize("method", ["post", "put"])
def test_invalid_create_and_update_leave_database_unchanged(api, changes, method):
    body = payload(**changes) if method == "post" else changes
    path = "/assets" if method == "post" else f"/assets/{api['asset']['id']}"
    response = getattr(api["client"], method)(PREFIX + path, headers=api["headers"]["admin"], json=body)
    assert response.status_code == 400, response.json
    with app.app_context():
        assert db.session.query(Asset).count() == 1
        assert db.session.query(AssetHistory).count() == 1
        assert db.session.query(Department).count() == 1
        assert db.session.get(Asset, api["asset"]["id"]).name == "Test Server"


@pytest.mark.parametrize("field", ["name", "asset_type", "ip_address", "department", "owner", "criticality"])
def test_missing_required_fields(api, field):
    body = payload()
    body.pop(field)
    response = api["client"].post(PREFIX + "/assets", headers=api["headers"]["admin"], json=body)
    assert response.status_code == 400
    assert field in response.json["error"]


@pytest.mark.parametrize("body", ["{broken", "[]", "null", '"string"'])
@pytest.mark.parametrize("method", ["post", "put"])
def test_nonobject_or_malformed_json(api, body, method):
    path = "/assets" if method == "post" else f"/assets/{api['asset']['id']}"
    response = getattr(api["client"], method)(PREFIX + path, headers=api["headers"]["admin"],
                                            data=body, content_type="application/json")
    assert response.status_code == 400


@pytest.mark.parametrize("field,value", [("asset_type", value) for value in
    ("Server", "Workstation", "Database", "Application", "Network Device", "Cloud Resource")]
    + [("criticality", value) for value in ("Low", "Medium", "High", "Critical")]
    + [("status", value) for value in ("Active", "Inactive", "Under Maintenance")])
def test_supported_choices_and_normalization(api, field, value):
    response = api["client"].post(PREFIX + "/assets", headers=api["headers"]["admin"],
                                 json=payload(**{field: value.lower()}))
    assert response.status_code == 201, response.json
    assert response.json["asset"][field] == value


def test_department_relationship_and_unicode_casefold(api):
    client, headers = api["client"], api["headers"]["admin"]
    asset_id = api["asset"]["id"]
    first = client.put(PREFIX + f"/assets/{asset_id}", headers=headers, json={"department": "Straße"})
    second = client.post(PREFIX + "/assets", headers=headers, json=payload(department="STRASSE"))
    assert first.status_code == 200 and second.status_code == 201
    assert first.json["asset"]["department_id"] == second.json["asset"]["department_id"]
    with app.app_context():
        department = db.session.get(Department, first.json["asset"]["department_id"])
        assert len(department.assets) == 2
        db.session.delete(department)
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()


def test_owner_relationship_validation_and_safe_user_deletion(api):
    client, headers = api["client"], api["headers"]["admin"]
    asset_id, employee_id = api["asset"]["id"], api["ids"]["employee"]
    mismatch = client.put(PREFIX + f"/assets/{asset_id}", headers=headers,
                          json={"owner_id": employee_id, "owner": "someone else"})
    assert mismatch.status_code == 400
    update = client.put(PREFIX + f"/assets/{asset_id}", headers=headers, json={"owner_id": employee_id})
    assert update.status_code == 200
    assert update.json["asset"]["owner"] == "Test employee"
    assert client.delete(PREFIX + f"/users/{employee_id}", headers=headers).status_code == 409
    assert client.delete(PREFIX + f"/assets/{asset_id}", headers=headers).status_code == 200
    assert client.delete(PREFIX + f"/users/{employee_id}", headers=headers).status_code == 200
    assert client.get(PREFIX + f"/assets/{asset_id}/history", headers=headers).status_code == 200


@pytest.mark.parametrize("owner", ["Test employee", "ASSET_EMPLOYEE", "EMPLOYEE@ASSET.EXAMPLE.TEST"])
def test_owner_text_resolves_unambiguous_account(api, owner):
    response = api["client"].post(PREFIX + "/assets", headers=api["headers"]["admin"], json=payload(owner=owner))
    assert response.status_code == 201
    assert response.json["asset"]["owner_id"] == api["ids"]["employee"]


def test_noop_update_and_nullable_optional_fields(api):
    path = PREFIX + f"/assets/{api['asset']['id']}"
    assert api["client"].put(path, headers=api["headers"]["admin"], json={"name": "Test Server"}).status_code == 400
    assert api["client"].put(path, headers=api["headers"]["admin"], json={}).status_code == 400
    response = api["client"].put(path, headers=api["headers"]["admin"],
        json={"name": "New", "owner_id": None, "operating_system": None, "location": None})
    assert response.status_code == 200
    assert response.json["asset"]["owner_id"] is None


@pytest.mark.parametrize("query", [{}, {"name": ""}, {"bad": "x"}, {"name": "a\nb"},
    {"name": "x" * 101}, {"criticality": "Urgent"}, {"ip_address": "bad"}, [("name", "a"), ("name", "b")]])
def test_search_invalid_input(api, query):
    response = api["client"].get(PREFIX + "/assets/search", headers=api["headers"]["admin"], query_string=query)
    assert response.status_code == 400


@pytest.mark.parametrize("query,found", [({"name": "test"}, True), ({"asset_type": "serv"}, True),
    ({"ip_address": "198.51.100.10"}, True), ({"department": "SEC"}, True),
    ({"criticality": "high"}, True), ({"name": "Test", "department": "Security", "criticality": "High"}, True),
    ({"name": "%"}, False), ({"name": "_"}, False), ({"name": "' OR 1=1 --"}, False),
    ({"name": "nonexistent"}, False)])
def test_search_filters_are_case_insensitive_and_wildcards_are_literal(api, query, found):
    response = api["client"].get(PREFIX + "/assets/search", headers=api["headers"]["analyst"], query_string=query)
    assert response.status_code == 200
    assert bool(response.json) is found


@pytest.mark.parametrize("method,suffix", [("get", ""), ("put", ""), ("delete", ""), ("get", "/history")])
@pytest.mark.parametrize("asset_id", [0, 999999, 2**64])
def test_nonexistent_or_out_of_range_resource_ids(api, method, suffix, asset_id):
    response = getattr(api["client"], method)(PREFIX + f"/assets/{asset_id}" + suffix,
                                            headers=api["headers"]["admin"])
    assert response.status_code == 404


def test_history_never_merges_deleted_and_new_assets(api):
    client, headers, old_id = api["client"], api["headers"]["admin"], api["asset"]["id"]
    assert client.put(PREFIX + f"/assets/{old_id}", headers=headers, json={"criticality": "Critical"}).status_code == 200
    assert client.delete(PREFIX + f"/assets/{old_id}", headers=headers).status_code == 200
    created = client.post(PREFIX + "/assets", headers=headers, json=payload(name="Replacement"))
    assert created.status_code == 201
    assert created.json["asset_id"] > old_id
    history = client.get(PREFIX + f"/assets/{old_id}/history", headers=headers).json["history"]
    assert [row["action"] for row in history] == ["created", "updated", "deleted"]
    assert all(row["user_id"] == api["ids"]["admin"] and row["timestamp"].endswith("Z") for row in history)
    assert history[1]["changes"]["criticality"] == {"before": "High", "after": "Critical"}


@pytest.mark.parametrize("operation", ["create", "update", "delete"])
def test_history_write_failure_rolls_back_entire_operation(api, operation):
    with app.app_context():
        engine = db.engine
    def fail_history(_connection, _cursor, statement, parameters, _context, _many):
        if statement.startswith("INSERT INTO asset_history"):
            raise IntegrityError(statement, parameters, Exception("isolated forced history failure"))
    event.listen(engine, "before_cursor_execute", fail_history)
    try:
        response = send(api, operation)
        assert response.status_code == 409, response.json
    finally:
        event.remove(engine, "before_cursor_execute", fail_history)
    with app.app_context():
        assert db.session.query(Asset).count() == 1
        assert db.session.get(Asset, api["asset"]["id"]).name == "Test Server"
        assert db.session.query(AssetHistory).count() == 1


def test_restrictive_related_record_preserved_on_delete(api):
    with app.app_context():
        db.session.execute(db.text("CREATE TABLE _test_asset_reference (asset_id INTEGER REFERENCES asset(id) ON DELETE RESTRICT)"))
        db.session.execute(db.text("INSERT INTO _test_asset_reference VALUES (:id)"), {"id": api["asset"]["id"]})
        db.session.commit()
    try:
        assert send(api, "delete").status_code == 409
        with app.app_context():
            assert db.session.query(AssetHistory).count() == 1
            assert db.session.execute(db.text("SELECT COUNT(*) FROM _test_asset_reference")).scalar() == 1
    finally:
        with app.app_context():
            db.session.execute(db.text("DROP TABLE _test_asset_reference"))
            db.session.commit()


def test_concurrent_asset_creation_gets_distinct_ids_and_history(tmp_path):
    script = '''
from concurrent.futures import ThreadPoolExecutor
import secrets
from flask_jwt_extended import create_access_token
from werkzeug.security import generate_password_hash
from app import app, db, User, Asset, AssetHistory
app.config['TESTING'] = True
with app.app_context():
    db.create_all()
    user = User(full_name='Admin',username='concurrent_admin',email='admin@example.test',
                department='Test',role='Security Administrator',account_status='Active',
                password_hash=generate_password_hash(secrets.token_urlsafe(24)))
    db.session.add(user); db.session.commit()
    token=create_access_token(identity=str(user.id))
def create(i):
    with app.test_client() as client:
        response=client.post('/assets',headers={'Authorization':'Bearer '+token},
            json=dict(name='Concurrent '+str(i),asset_type='Server',ip_address='198.51.100.1',
                      department='Test',owner='Admin',criticality='High'))
        assert response.status_code==201, response.json
        return response.json['asset_id']
with ThreadPoolExecutor(max_workers=2) as pool:
    ids=list(pool.map(create, range(2)))
assert len(set(ids))==2
with app.app_context():
    assert db.session.query(Asset).count()==2
    assert db.session.query(AssetHistory).count()==2
'''
    environment = dict(os.environ, SQLALCHEMY_DATABASE_URI="sqlite:///" + (tmp_path / "concurrent.db").as_posix(),
                       JWT_SECRET_KEY=secrets.token_urlsafe(32))
    result = subprocess.run([sys.executable, "-c", script], env=environment,
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
