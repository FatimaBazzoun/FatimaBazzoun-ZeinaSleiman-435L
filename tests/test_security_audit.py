"""Local-only Security Audit tests; never connect to a live database."""
from datetime import datetime, timedelta, timezone
import os
import secrets

import jwt as pyjwt
import pytest
from flask_jwt_extended import create_access_token, create_refresh_token, decode_token
from sqlalchemy import event
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

os.environ["SQLALCHEMY_DATABASE_URI"] = "sqlite://"
os.environ["JWT_SECRET_KEY"] = secrets.token_urlsafe(32)
from app import app, db, AuditLog, User, Asset, AssetHistory, Incident, InvestigationNote, Threat

PREFIX = "/Fatima-Bazzoun-Zeina"
ROLES = {"admin": "Security Administrator", "analyst": "Security Analyst", "auditor": "Auditor", "employee": "Regular Employee/User"}
OPERATIONS = {
    "create": ("post", "/logs", {"admin"}),
    "list": ("get", "/logs", {"admin", "auditor"}),
    "one": ("get", "/logs/{id}", {"admin", "auditor", "analyst"}),
    "search": ("get", "/logs/search?action=BASE", {"admin", "auditor", "analyst"}),
    "delete": ("delete", "/logs/{id}", {"admin"}),
    "user": ("get", "/logs/user/{user}", {"admin", "auditor"}),
}


@pytest.fixture
def api():
    password = secrets.token_urlsafe(24)
    app.config["TESTING"] = True
    with app.app_context():
        assert str(db.engine.url) == "sqlite://", "Refusing non-isolated database"
        db.drop_all()
        db.create_all()
        hashed = generate_password_hash(password, method="pbkdf2:sha256:1")
        users = {key: User(full_name="Test " + key, username="audit_" + key, email=key + "@audit.example.test",
                           department="Security", role=role, account_status="Active", password_hash=hashed)
                 for key, role in {**ROLES, "quiet": "Regular Employee/User"}.items()}
        db.session.add_all(users.values())
        db.session.flush()
        entries = [AuditLog(user_id=users["admin"].id, action="BASE_ADMIN", description="Baseline record",
                            severity="Information", related_service="Audit Test", timestamp=datetime(2026, 1, 2, 0, 0)),
                   AuditLog(user_id=users["employee"].id, action="BASE_EMPLOYEE", description="Employee record",
                            severity="Warning", related_service="Audit Test", timestamp=datetime(2026, 1, 2, 23, 59, 59))]
        db.session.add_all(entries)
        asset = Asset(name="Audit asset", asset_type="Server", ip_address="198.51.100.50", department="Test",
                      owner="Unlinked", criticality="High", status="Active")
        db.session.add(asset)
        db.session.flush()
        incident = Incident(title="Audit incident", description="Evidence", category="Test", severity="High",
                            reporter_id=users["employee"].id, asset_id=asset.id, assigned_analyst_id=users["analyst"].id,
                            status="Open")
        db.session.add(incident)
        db.session.commit()
        ids = {key: user.id for key, user in users.items()}
        tokens = {key: create_access_token(identity=str(user.id)) for key, user in users.items()}
        log_id, asset_id, incident_id = entries[0].id, asset.id, incident.id
    yield dict(client=app.test_client(), ids=ids, tokens=tokens, password=password, log_id=log_id,
               asset_id=asset_id, incident_id=incident_id,
               headers={key: {"Authorization": "Bearer " + token} for key, token in tokens.items()})
    with app.app_context():
        db.session.remove()
        db.drop_all()


def body(api, **changes):
    result = dict(user_id=api["ids"]["employee"], action="MANUAL_VERIFICATION", description="Explicit disposable test record",
                  severity="Information", related_service="Audit Test")
    result.update(changes)
    return result


def send(api, operation, role="admin", headers=None):
    method, path, _ = OPERATIONS[operation]
    kwargs = dict(headers=api["headers"][role] if headers is None else headers)
    if operation == "create":
        kwargs["json"] = body(api)
    return getattr(api["client"], method)(PREFIX + path.format(id=api["log_id"], user=api["ids"]["employee"]), **kwargs)


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("role", ROLES)
def test_all_six_endpoints_all_roles(api, operation, role):
    expected = (201 if operation == "create" else 200) if role in OPERATIONS[operation][2] else 403
    assert send(api, operation, role).status_code == expected
    if expected == 403:
        with app.app_context():
            entry = db.session.execute(db.select(AuditLog).where(AuditLog.action == "UNAUTHORIZED_ACCESS")).scalar_one()
            assert entry.user_id == api["ids"][role] and entry.severity == "Warning"


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("failure", ["missing", "malformed", "expired", "signature", "refresh", "missing_user", "huge", "huge_binding", "bad_binding", "unicode_binding", "integer_identity", "null_identity"])
def test_jwt_failures_logged_without_false_user_attribution(api, operation, failure):
    token = api["tokens"]["admin"]
    with app.app_context():
        if failure == "missing":
            headers = {}
        else:
            if failure == "malformed":
                token = "not-a-jwt"
            elif failure == "expired":
                token = create_access_token(identity=str(api["ids"]["admin"]), expires_delta=timedelta(seconds=-1))
            elif failure == "refresh":
                token = create_refresh_token(identity=str(api["ids"]["admin"]))
            else:
                claims = decode_token(token)
                if failure in ("huge", "huge_binding", "missing_user"):
                    claims["sub"] = str(2**64) if failure.startswith("huge") else "999999"
                    if failure != "huge_binding":
                        claims.pop("account_binding")
                elif failure == "bad_binding":
                    claims["account_binding"] = "0" * 64
                elif failure == "unicode_binding":
                    claims["account_binding"] = "é" * 64
                elif failure == "integer_identity":
                    claims["sub"] = api["ids"]["admin"]
                elif failure == "null_identity":
                    claims["sub"] = None
                token = pyjwt.encode(claims, secrets.token_urlsafe(32) if failure == "signature" else app.config["JWT_SECRET_KEY"], algorithm="HS256")
            headers = {"Authorization": "Bearer " + token}
    assert send(api, operation, headers=headers).status_code == 401
    with app.app_context():
        entry = db.session.execute(db.select(AuditLog).where(AuditLog.action == "UNAUTHORIZED_ACCESS")).scalar_one()
        assert entry.user_id is None and token not in entry.description


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("status", ["Inactive", "Suspended"])
def test_account_status_on_every_endpoint(api, operation, role, status):
    with app.app_context():
        db.session.get(User, api["ids"][role]).account_status = status
        db.session.commit()
    assert send(api, operation, role).status_code == 401


@pytest.mark.parametrize("severity", ["Information", "Warning", "Error", "Critical"])
def test_create_actual_timestamp_user_relationship_and_safe_response(api, severity):
    start = datetime.now(timezone.utc)
    response = api["client"].post(PREFIX + "/logs", headers=api["headers"]["admin"], json=body(api, severity=severity))
    assert response.status_code == 201
    result = response.json["log"]
    assert set(result) == {"id", "user_id", "action", "description", "timestamp", "severity", "related_service"}
    assert datetime.fromisoformat(result["timestamp"].replace("Z", "+00:00")) >= start
    assert result["severity"] == severity
    with app.app_context():
        entry = db.session.get(AuditLog, result["id"])
        assert entry.user.id == api["ids"]["employee"] and entry in entry.user.audit_logs
        automatic = db.session.execute(db.select(AuditLog).where(AuditLog.action == "AUDIT_LOG_CREATED")).scalar_one()
        assert automatic.user_id == api["ids"]["admin"]


INVALID = [{field: value} for field in ("action", "description", "severity", "related_service")
           for value in (None, "", " ", 1, True, [], {})]
INVALID += [{"user_id": value} for value in (None, 0, -1, True, "1", 1.5, 999999, 2**64)]
INVALID += [{"action": "x" * 101}, {"related_service": "x" * 101}, {"description": "x" * 10001},
            {"severity": "Low"}, {"description": "bad\x00text"}, {"action": "bad\nvalue"},
            {"timestamp": "2000-01-01"}, {"id": 22}, {"password": "not-an-accepted-field"}]


@pytest.mark.parametrize("changes", INVALID)
def test_invalid_log_has_no_insertions(api, changes):
    response = api["client"].post(PREFIX + "/logs", headers=api["headers"]["admin"], json=body(api, **changes))
    assert response.status_code == 400, response.json
    with app.app_context():
        assert db.session.query(AuditLog).count() == 2


@pytest.mark.parametrize("field", ["user_id", "action", "description", "severity", "related_service"])
def test_missing_required_manual_fields(api, field):
    data = body(api)
    data.pop(field)
    assert api["client"].post(PREFIX + "/logs", headers=api["headers"]["admin"], json=data).status_code == 400


@pytest.mark.parametrize("data", ["{broken", "[]", "null", '"text"', "123", "{}", ""])
def test_malformed_or_nonobject_json(api, data):
    assert api["client"].post(PREFIX + "/logs", headers=api["headers"]["admin"], data=data, content_type="application/json").status_code == 400


@pytest.mark.parametrize("query,expected", [("date=2026-01-02", 2), ("action=base", 2), ("severity=warning", 1),
                                            ("related_service=audit", 2), ("date=2026-01-03", 0),
                                            ("action=BASE&severity=Information&related_service=Test", 1),
                                            ("action=%25", 0), ("action=_", 2), ("action=%27%20OR%201%3D1--", 0)])
def test_search_all_filters_and_utc_day_boundaries(api, query, expected):
    response = api["client"].get(PREFIX + "/logs/search?" + query, headers=api["headers"]["analyst"])
    assert response.status_code == 200 and len(response.json) == expected
    response = api["client"].get(PREFIX + f'/logs/search?user_id={api["ids"]["employee"]}', headers=api["headers"]["auditor"])
    assert len(response.json) == 1 and response.json[0]["user_id"] == api["ids"]["employee"]


@pytest.mark.parametrize("query", ["unknown=x", "action=", "action=x&action=y", "user_id=0", "user_id=-1", "user_id=true",
                                   "user_id=1.1", "user_id=" + str(2**64), "date=2026-02-30", "date=2026-1-2", "date=0000-01-01",
                                   "date=2026-01-02T00:00:00Z", "severity=High", "related_service=%00", "action=" + "x" * 101])
def test_invalid_search_filters(api, query):
    assert api["client"].get(PREFIX + "/logs/search?" + query, headers=api["headers"]["admin"]).status_code == 400


def test_by_user_is_scoped_and_empty_existing_user(api):
    response = send(api, "user", "auditor")
    assert response.status_code == 200 and len(response.json) == 1
    assert all(entry["user_id"] == api["ids"]["employee"] for entry in response.json)
    empty = api["client"].get(PREFIX + f'/logs/user/{api["ids"]["quiet"]}', headers=api["headers"]["admin"])
    assert empty.status_code == 200 and empty.json == []


@pytest.mark.parametrize("path", ["/logs/0", "/logs/999999", "/logs/" + str(2**64), "/logs/user/0", "/logs/user/999999", "/logs/user/" + str(2**64)])
def test_missing_user_or_log(api, path):
    assert api["client"].get(PREFIX + path, headers=api["headers"]["admin"]).status_code == 404


def test_delete_records_deletion_and_never_reuses_log_id(api):
    new = api["client"].post(PREFIX + "/logs", headers=api["headers"]["admin"], json=body(api)).json["log_id"]
    response = api["client"].delete(PREFIX + f"/logs/{new}", headers=api["headers"]["admin"])
    assert response.status_code == 200
    assert api["client"].get(PREFIX + f"/logs/{new}", headers=api["headers"]["admin"]).status_code == 404
    with app.app_context():
        deletion = db.session.execute(db.select(AuditLog).where(AuditLog.action == "AUDIT_LOG_DELETED")).scalar_one()
        assert deletion.id > new and str(new) in deletion.description


def test_immutability_at_http_orm_and_raw_sql_layers(api):
    path = PREFIX + f'/logs/{api["log_id"]}'
    assert api["client"].put(path, headers=api["headers"]["admin"], json={"description": "tamper"}).status_code == 405
    assert api["client"].patch(path, headers=api["headers"]["admin"], json={"description": "tamper"}).status_code == 405
    with app.app_context():
        entry = db.session.get(AuditLog, api["log_id"])
        entry.description = "tamper"
        with pytest.raises(IntegrityError, match="immutable"):
            db.session.commit()
        db.session.rollback()
        with pytest.raises(IntegrityError, match="immutable"):
            db.session.execute(db.text("UPDATE audit_log SET severity='Critical' WHERE id=:id"), {"id": api["log_id"]})
        db.session.rollback()
        assert db.session.get(AuditLog, api["log_id"]).description == "Baseline record"


def test_referenced_user_deletion_is_restrictive_even_when_relationship_loaded(api):
    with app.app_context():
        user = db.session.get(User, api["ids"]["employee"])
        assert user.audit_logs
    response = api["client"].delete(PREFIX + f'/users/{api["ids"]["employee"]}', headers=api["headers"]["admin"])
    assert response.status_code == 409
    with app.app_context():
        assert db.session.get(User, api["ids"]["employee"]) is not None
        assert db.session.query(AuditLog).count() == 2


def test_success_failed_login_and_secret_free_automatic_logs(api):
    response = api["client"].post(PREFIX + "/users/login", json={"username": "audit_admin", "password": api["password"]})
    assert response.status_code == 200
    token = response.json["access_token"]
    assert api["client"].post(PREFIX + "/users/login", json={"username": "audit_admin", "password": "wrong-" + secrets.token_urlsafe(12)}).status_code == 401
    assert api["client"].get(PREFIX + "/assets?token=" + token, headers=api["headers"]["employee"]).status_code == 403
    with app.app_context():
        entries = db.session.execute(db.select(AuditLog).where(AuditLog.action.in_(["LOGIN_SUCCESS", "LOGIN_FAILURE", "UNAUTHORIZED_ACCESS"]))).scalars().all()
        assert len(entries) == 3
        assert {entry.action for entry in entries} == {"LOGIN_SUCCESS", "LOGIN_FAILURE", "UNAUTHORIZED_ACCESS"}
        failure = next(entry for entry in entries if entry.action == "LOGIN_FAILURE")
        assert failure.user_id is None
        for entry in entries:
            assert token not in entry.description and api["password"] not in entry.description and "audit_admin" not in entry.description


def test_user_creation_role_update_removal_profile_and_deletion_events(api):
    data = dict(full_name="Disposable User", username="audit_new", email="audit.new@example.test",
                password=secrets.token_urlsafe(24), department="Test", role="Regular Employee/User")
    created = api["client"].post(PREFIX + "/users/register", headers=api["headers"]["admin"], json=data)
    assert created.status_code == 201
    user_id = created.json["user_id"]
    url = PREFIX + f"/users/{user_id}"
    assert api["client"].post(url + "/role", headers=api["headers"]["admin"], json={"role": "Security Analyst"}).status_code == 200
    assert api["client"].put(url + "/role", headers=api["headers"]["admin"], json={"role": "Auditor"}).status_code == 200
    assert api["client"].delete(url + "/role", headers=api["headers"]["admin"]).status_code == 200
    assert api["client"].put(url, headers=api["headers"]["admin"], json={"department": "Changed"}).status_code == 200
    assert api["client"].delete(url, headers=api["headers"]["admin"]).status_code == 200
    with app.app_context():
        actions = [entry.action for entry in db.session.execute(db.select(AuditLog).where(AuditLog.action != "BASE_ADMIN", AuditLog.action != "BASE_EMPLOYEE")).scalars()]
        assert actions == ["USER_CREATED", "ROLE_CHANGED", "ROLE_CHANGED", "ROLE_CHANGED", "USER_UPDATED", "USER_DELETED"]


def test_public_registration_does_not_invent_authenticated_actor(api):
    created = api["client"].post(PREFIX + "/users/register", json=dict(full_name="Public User", username="public_audit",
         email="public.audit@example.test", password=secrets.token_urlsafe(24), department="Test", role="Regular Employee/User"))
    assert created.status_code == 201
    with app.app_context():
        entry = db.session.execute(db.select(AuditLog).where(AuditLog.action == "USER_CREATED")).scalar_one()
        assert entry.user_id is None and str(created.json["user_id"]) in entry.description


def test_asset_and_threat_mutations_generate_real_audit_events(api):
    asset = api["client"].post(PREFIX + "/assets", headers=api["headers"]["admin"], json=dict(name="Audit new asset", asset_type="Server",
         ip_address="198.51.100.88", department="Test", owner="Legacy text", criticality="Low"))
    assert asset.status_code == 201
    asset_id = asset.json["asset_id"]
    assert api["client"].put(PREFIX + f"/assets/{asset_id}", headers=api["headers"]["admin"], json={"criticality": "Critical"}).status_code == 200
    assert api["client"].delete(PREFIX + f"/assets/{asset_id}", headers=api["headers"]["admin"]).status_code == 200
    threat = api["client"].post(PREFIX + "/threats", headers=api["headers"]["admin"], json=dict(threat_type="Domain", threat_value="audit.example.test", description="Test", severity="Low", source="Test"))
    assert threat.status_code == 201
    threat_id = threat.json["threat_id"]
    assert api["client"].put(PREFIX + f"/threats/{threat_id}", headers=api["headers"]["admin"], json={"severity": "High"}).status_code == 200
    assert api["client"].delete(PREFIX + f"/threats/{threat_id}", headers=api["headers"]["admin"]).status_code == 200
    with app.app_context():
        for action in ("ASSET_CREATED", "ASSET_UPDATED", "ASSET_DELETED", "THREAT_CREATED", "THREAT_UPDATED", "THREAT_DELETED"):
            entry = db.session.execute(db.select(AuditLog).where(AuditLog.action == action)).scalar_one()
            assert entry.user_id == api["ids"]["admin"]


def test_incident_creation_assignment_status_and_note_logged(api):
    created = api["client"].post(PREFIX + "/incidents", headers=api["headers"]["employee"], json=dict(title="New audit incident",
         description="Test", category="Test", severity="Low", reporter_id=api["ids"]["employee"], asset_id=api["asset_id"]))
    assert created.status_code == 201
    incident_id = created.json["incident_id"]
    url = PREFIX + f"/incidents/{incident_id}"
    assert api["client"].put(url + "/assign", headers=api["headers"]["admin"], json={"analyst_id": api["ids"]["analyst"]}).status_code == 200
    assert api["client"].put(url + "/status", headers=api["headers"]["analyst"], json={"status": "Under Investigation"}).status_code == 200
    assert api["client"].post(url + "/notes", headers=api["headers"]["analyst"], json={"content": "Recorded evidence"}).status_code == 201
    with app.app_context():
        expected = {"INCIDENT_CREATED": "employee", "INCIDENT_ASSIGNED": "admin", "INCIDENT_STATUS_CHANGED": "analyst", "INVESTIGATION_NOTE_CREATED": "analyst"}
        for action, role in expected.items():
            entry = db.session.execute(db.select(AuditLog).where(AuditLog.action == action)).scalar_one()
            assert entry.user_id == api["ids"][role] and entry.related_service == "Incident Management"


@pytest.mark.parametrize("path,role", [("/users", "employee"), ("/assets", "employee"), ("/incidents", "analyst"), ("/threats", "employee"), ("/logs", "analyst")])
def test_access_denials_across_all_implemented_services(api, path, role):
    assert api["client"].get(PREFIX + path, headers=api["headers"][role]).status_code == 403
    with app.app_context():
        entry = db.session.execute(db.select(AuditLog).where(AuditLog.action == "UNAUTHORIZED_ACCESS")).scalar_one()
        assert entry.user_id == api["ids"][role]


@pytest.mark.parametrize("operation", ["asset", "threat", "user", "role", "incident", "assign", "status", "note", "login", "denial", "log_delete"])
def test_audit_storage_failure_rolls_back_business_mutation_and_returns_503(api, operation):
    with app.app_context():
        engine = db.engine
        original_name = db.session.get(User, api["ids"]["quiet"]).full_name
        original_login = db.session.get(User, api["ids"]["admin"]).last_login_at
    def fail(_conn, _cursor, statement, parameters, _context, _many):
        if statement.startswith("INSERT INTO audit_log"):
            raise IntegrityError(statement, parameters, Exception("forced isolated audit failure"))
    event.listen(engine, "before_cursor_execute", fail)
    try:
        headers = api["headers"]["admin"]
        if operation == "asset":
            response = api["client"].post(PREFIX + "/assets", headers=headers, json=dict(name="Must rollback", asset_type="Server", ip_address="198.51.100.90", department="Test", owner="Legacy", criticality="Low"))
        elif operation == "threat":
            response = api["client"].post(PREFIX + "/threats", headers=headers, json=dict(threat_type="Domain", threat_value="rollback.example.test", description="Test", severity="Low", source="Test"))
        elif operation == "user":
            response = api["client"].put(PREFIX + f'/users/{api["ids"]["quiet"]}', headers=headers, json={"full_name": "Must rollback"})
        elif operation == "role":
            response = api["client"].post(PREFIX + f'/users/{api["ids"]["quiet"]}/role', headers=headers, json={"role": "Security Analyst"})
        elif operation == "incident":
            response = api["client"].post(PREFIX + "/incidents", headers=headers, json=dict(title="Must rollback", description="Test", category="Test", severity="Low", reporter_id=api["ids"]["employee"], asset_id=api["asset_id"]))
        elif operation == "assign":
            response = api["client"].put(PREFIX + f'/incidents/{api["incident_id"]}/assign', headers=headers, json={"analyst_id": api["ids"]["analyst"]})
            # Existing assignment is a no-op: remove it before exercising actual write.
            if response.status_code == 409:
                with app.app_context():
                    db.session.get(Incident, api["incident_id"]).assigned_analyst_id = None
                    db.session.commit()
                response = api["client"].put(PREFIX + f'/incidents/{api["incident_id"]}/assign', headers=headers, json={"analyst_id": api["ids"]["analyst"]})
        elif operation == "status":
            response = api["client"].put(PREFIX + f'/incidents/{api["incident_id"]}/status', headers=headers, json={"status": "Under Investigation"})
        elif operation == "note":
            response = api["client"].post(PREFIX + f'/incidents/{api["incident_id"]}/notes', headers=headers, json={"content": "Must rollback"})
        elif operation == "login":
            response = api["client"].post(PREFIX + "/users/login", json={"username": "audit_admin", "password": api["password"]})
        elif operation == "denial":
            response = api["client"].get(PREFIX + "/logs", headers=api["headers"]["employee"])
        else:
            response = send(api, "delete")
        assert response.status_code == 503, response.json
    finally:
        event.remove(engine, "before_cursor_execute", fail)
    with app.app_context():
        assert db.session.query(AuditLog).count() == 2
        assert db.session.query(Asset).count() == 1 and db.session.query(AssetHistory).count() == 0
        assert db.session.query(Threat).count() == 0 and db.session.query(Incident).count() == 1
        assert db.session.query(InvestigationNote).count() == 0
        assert db.session.get(Incident, api["incident_id"]).status == "Open"
        assert db.session.get(User, api["ids"]["quiet"]).full_name == original_name
        assert db.session.get(User, api["ids"]["quiet"]).role == "Regular Employee/User"
        assert db.session.get(User, api["ids"]["admin"]).last_login_at == original_login
