"""Local-only Notification RBAC, recipient isolation, validation and atomicity."""
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import secrets
import subprocess
import sys

import jwt as pyjwt
import pytest
from flask_jwt_extended import create_access_token, create_refresh_token
from sqlalchemy import event
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

os.environ["SQLALCHEMY_DATABASE_URI"] = "sqlite://"
os.environ["JWT_SECRET_KEY"] = secrets.token_urlsafe(32)
from app import app, db, User, Asset, Notification, NotificationService, AuditLog, Incident, Threat, Vulnerability, NOTIFICATION_TYPES

PREFIX = "/Fatima-Bazzoun-Zeina"
ROLES = {"admin": "Security Administrator", "analyst": "Security Analyst", "employee": "Regular Employee/User", "auditor": "Auditor"}
OPERATIONS = {"create": ("post", "/notifications", {"admin"}),
              "user": ("get", "/notifications/user/{user_id}", set(ROLES)),
              "one": ("get", "/notifications/{id}", set(ROLES)),
              "read": ("put", "/notifications/{id}/read", {"admin", "analyst", "employee"}),
              "search": ("get", "/notifications/search", {"admin", "analyst", "auditor"}),
              "delete": ("delete", "/notifications/{id}", {"admin"})}


@pytest.fixture
def api():
    app.config["TESTING"] = True
    with app.app_context():
        assert str(db.engine.url) == "sqlite://", "Refusing non-isolated database"
        db.drop_all(); db.create_all()
        hashed = generate_password_hash(secrets.token_urlsafe(24), method="pbkdf2:sha256:1")
        users = {key: User(full_name=key, username="notify_" + key, email=key + "@notify.example.test", department="Test",
                          role=role, account_status="Active", password_hash=hashed) for key, role in ROLES.items()}
        db.session.add_all(users.values()); db.session.flush()
        rows = {key: Notification(user_id=user.id, title="Baseline " + key, message="Disposable fixture", notification_type="System Notification",
                    severity="Medium", status="Unread", created_at=datetime.now(timezone.utc) - timedelta(seconds=2)) for key, user in users.items()}
        db.session.add_all(rows.values()); db.session.commit()
        ids = {key: user.id for key, user in users.items()}
        row_ids = {key: row.id for key, row in rows.items()}
        tokens = {key: create_access_token(identity=str(user.id)) for key, user in users.items()}
    yield dict(client=app.test_client(), ids=ids, row_ids=row_ids, tokens=tokens,
               headers={key: {"Authorization": "Bearer " + token} for key, token in tokens.items()})
    with app.app_context():
        db.session.remove(); db.drop_all()


def body(api, **changes):
    result = dict(user_id=api["ids"]["employee"], title="Disposable alert", message="Local verification",
                  notification_type="Security Alert", severity="High")
    result.update(changes)
    return result


def send(api, operation, role="admin", headers=None):
    method, path, _ = OPERATIONS[operation]
    options = {"headers": api["headers"][role] if headers is None else headers}
    if operation == "create":
        options["json"] = body(api)
    return getattr(api["client"], method)(PREFIX + path.format(id=api["row_ids"][role], user_id=api["ids"][role]), **options)


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("role", ROLES)
def test_endpoint_role_matrix(api, operation, role):
    expected = (201 if operation == "create" else 200) if role in OPERATIONS[operation][2] else 403
    response = send(api, operation, role)
    assert response.status_code == expected
    with app.app_context():
        logs = db.session.query(AuditLog).all()
        if expected == 403:
            assert len(logs) == 1 and logs[0].action == "UNAUTHORIZED_ACCESS"
            assert logs[0].related_service == "Notification Management"
        elif operation in ("create", "read", "delete"):
            assert len(logs) == 1 and logs[0].action == "NOTIFICATION_" + {"create": "CREATED", "read": "READ", "delete": "DELETED"}[operation]
            assert logs[0].user_id == api["ids"][role]


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("failure", ["missing", "malformed", "expired", "signature", "refresh", "missing_user", "huge", "bad_binding", "integer_identity", "null_identity"])
def test_jwt_failures(api, operation, failure):
    token = api["tokens"]["admin"]
    with app.app_context():
        if failure == "missing":
            headers = {}
        else:
            if failure == "malformed": token = "not-a-token"
            elif failure == "expired": token = create_access_token(identity=str(api["ids"]["admin"]), expires_delta=timedelta(seconds=-1))
            elif failure == "signature": token = pyjwt.encode({"sub": "1", "exp": datetime.now(timezone.utc) + timedelta(hours=1)}, secrets.token_urlsafe(32), algorithm="HS256")
            elif failure == "refresh": token = create_refresh_token(identity=str(api["ids"]["admin"]))
            elif failure == "missing_user": token = create_access_token(identity="999999")
            elif failure == "huge":
                claims = pyjwt.decode(token, app.config["JWT_SECRET_KEY"], algorithms=["HS256"])
                claims["sub"] = str(2**64)
                token = pyjwt.encode(claims, app.config["JWT_SECRET_KEY"], algorithm="HS256")
            elif failure == "bad_binding": token = create_access_token(identity=str(api["ids"]["admin"]), additional_claims={"account_binding": "bad"})
            elif failure == "integer_identity": token = create_access_token(identity=1)
            elif failure == "null_identity": token = create_access_token(identity=None)
            headers = {"Authorization": "Bearer " + token}
    assert send(api, operation, headers=headers).status_code == 401


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("status", ["Inactive", "Suspended"])
def test_disabled_accounts(api, operation, role, status):
    with app.app_context():
        db.session.get(User, api["ids"][role]).account_status = status; db.session.commit()
    assert send(api, operation, role).status_code == 401


@pytest.mark.parametrize("operation", ["user", "one", "read"])
@pytest.mark.parametrize("role", ["employee", "analyst"])
def test_recipient_isolation(api, operation, role):
    path = OPERATIONS[operation][1].format(id=api["row_ids"]["auditor"], user_id=api["ids"]["auditor"])
    assert getattr(api["client"], OPERATIONS[operation][0])(PREFIX + path, headers=api["headers"][role]).status_code == 403


@pytest.mark.parametrize("kind", NOTIFICATION_TYPES)
@pytest.mark.parametrize("severity", ["Low", "Medium", "High", "Critical"])
def test_all_types_and_severities(api, kind, severity):
    response = api["client"].post(PREFIX + "/notifications", headers=api["headers"]["admin"],
        json=body(api, notification_type=" " + kind.lower() + " ", severity=severity.lower()))
    assert response.status_code == 201
    row = response.json["notification"]
    assert set(row) == {"id", "user_id", "title", "message", "notification_type", "severity", "status", "created_at", "read_at"}
    assert row["notification_type"] == kind and row["severity"] == severity
    assert row["status"] == "Unread" and row["read_at"] is None and row["created_at"].endswith("Z")


@pytest.mark.parametrize("field", ["user_id", "title", "message", "notification_type", "severity"])
def test_required_fields(api, field):
    payload = body(api); payload.pop(field)
    assert api["client"].post(PREFIX + "/notifications", json=payload, headers=api["headers"]["admin"]).status_code == 400


@pytest.mark.parametrize("field,value", [(f, v) for f in ("title", "message") for v in (None, "", "  ", True, 9, [], {}, "bad\x00text", "bad\x7ftext")]
    + [("title", "x" * 201), ("title", "line\nbreak"), ("message", "x" * 10001)]
    + [("user_id", v) for v in (None, True, False, 0, -1, "1", 1.0, [], {}, 999999, 2**64)]
    + [(f, v) for f in ("notification_type", "severity") for v in (None, True, 1, [], {}, "", "unknown", "High\n")]
    + [(f, v) for f, v in (("id", 42), ("status", "Read"), ("read_at", "2026-01-01"), ("created_at", "2026-01-01"), ("role", "Security Administrator"))])
def test_invalid_fields_and_no_partial_writes(api, field, value):
    response = api["client"].post(PREFIX + "/notifications", json=body(api, **{field: value}), headers=api["headers"]["admin"])
    assert response.status_code == 400
    with app.app_context():
        assert db.session.query(Notification).count() == 4 and db.session.query(AuditLog).count() == 0


@pytest.mark.parametrize("data", ["{", "null", "[]", "42", '"text"', "{}", "", "true"])
def test_invalid_json(api, data):
    assert api["client"].post(PREFIX + "/notifications", data=data, content_type="application/json", headers=api["headers"]["admin"]).status_code == 400


def test_repeated_notifications_not_artificially_unique_and_multiline(api):
    for _ in range(2):
        assert api["client"].post(PREFIX + "/notifications", json=body(api, message="Line1\nLine2\ttext"), headers=api["headers"]["admin"]).status_code == 201


@pytest.mark.parametrize("role", ["admin", "analyst", "employee"])
def test_mark_read_actual_time_idempotency(api, role):
    before = datetime.now(timezone.utc)
    first = send(api, "read", role)
    assert first.status_code == 200
    row = first.json["notification"]
    assert row["status"] == "Read" and before <= datetime.fromisoformat(row["read_at"].replace("Z", "+00:00")) <= datetime.now(timezone.utc)
    second = send(api, "read", role)
    assert second.status_code == 200 and second.json["notification"]["read_at"] == row["read_at"]
    with app.app_context(): assert db.session.query(AuditLog).count() == 1


@pytest.mark.parametrize("raw", ["{}", '{"status":"Unread"}', '{"read_at":"2020-01-01"}', "bad"])
def test_read_does_not_accept_client_history(api, raw):
    assert api["client"].put(PREFIX + f'/notifications/{api["row_ids"]["employee"]}/read', data=raw, content_type="application/json", headers=api["headers"]["employee"]).status_code == 400


@pytest.mark.parametrize("query", ["", "notification_type=System%20Notification", "severity=Medium", "status=Unread", "user_id=1", "user_id=1&notification_type=System%20Notification&severity=Medium&status=Unread"])
def test_search_all_filters_and_and_combination(api, query):
    response = api["client"].get(PREFIX + "/notifications/search?" + query, headers=api["headers"]["auditor"])
    assert response.status_code == 200
    assert len(response.json) == (1 if "user_id" in query else 4)


@pytest.mark.parametrize("query", ["user_id=999999", "notification_type=Threat%20Alert", "severity=Low", "status=Read"])
def test_empty_search(api, query):
    response = api["client"].get(PREFIX + "/notifications/search?" + query, headers=api["headers"]["admin"])
    assert response.status_code == 200 and response.json == []


@pytest.mark.parametrize("query", ["unknown=x", "user_id=", "user_id=0", "user_id=-1", "user_id=true", "user_id=1.0", "user_id=" + str(2**64),
    "severity=", "severity=Urgent", "status=Resolved", "notification_type=Fake", "severity=Medium&severity=High", "status=Unread%00", "user_id=1%20OR%201=1"])
def test_invalid_search(api, query):
    assert api["client"].get(PREFIX + "/notifications/search?" + query, headers=api["headers"]["admin"]).status_code == 400


def test_analyst_search_cannot_bypass_recipient_scope(api):
    response = send(api, "search", "analyst")
    assert [r["user_id"] for r in response.json] == [api["ids"]["analyst"]]
    assert api["client"].get(PREFIX + "/notifications/search?user_id=" + str(api["ids"]["employee"]), headers=api["headers"]["analyst"]).status_code == 403


@pytest.mark.parametrize("missing", [0, 999999, 2**64])
@pytest.mark.parametrize("operation", ["one", "read", "delete", "user"])
def test_missing_resources(api, operation, missing):
    path = OPERATIONS[operation][1].format(id=missing, user_id=missing)
    assert getattr(api["client"], OPERATIONS[operation][0])(PREFIX + path, headers=api["headers"]["admin"]).status_code == 404


def test_existing_user_empty_results_and_fk_safe_deletion(api):
    with app.app_context():
        user = User(full_name="Disposable", username="notify_empty", email="empty@notify.example.test", department="Test",
                    role=ROLES["employee"], account_status="Active", password_hash=secrets.token_urlsafe(32))
        db.session.add(user); db.session.commit(); identifier = user.id
    response = api["client"].get(PREFIX + f"/notifications/user/{identifier}", headers=api["headers"]["auditor"])
    assert response.status_code == 200 and response.json == []
    created = api["client"].post(PREFIX + "/notifications", json=body(api, user_id=identifier), headers=api["headers"]["admin"])
    assert created.status_code == 201
    with app.app_context(): assert db.session.get(User, identifier).notifications
    assert api["client"].delete(PREFIX + f"/users/{identifier}", headers=api["headers"]["admin"]).status_code == 409
    assert api["client"].delete(PREFIX + f'/notifications/{created.json["notification_id"]}', headers=api["headers"]["admin"]).status_code == 200
    assert api["client"].delete(PREFIX + f"/users/{identifier}", headers=api["headers"]["admin"]).status_code == 200
    with app.app_context(): assert db.session.query(Notification).count() == 4


@pytest.mark.parametrize("operation", ["create", "read", "delete"])
@pytest.mark.parametrize("failure", ["audit", "notification"])
def test_atomic_failure(api, operation, failure):
    with app.app_context(): engine = db.engine
    def fail(_conn, _cursor, statement, parameters, _context, _many):
        target = "INSERT INTO audit_log" if failure == "audit" else {"create": "INSERT INTO notification", "read": "UPDATE notification", "delete": "DELETE FROM notification"}[operation]
        if statement.startswith(target): raise IntegrityError(statement, parameters, Exception("Isolated failure"))
    event.listen(engine, "before_cursor_execute", fail)
    try:
        response = send(api, operation)
        assert response.status_code == (503 if failure == "audit" or operation == "create" else 409)
    finally: event.remove(engine, "before_cursor_execute", fail)
    with app.app_context():
        assert db.session.query(Notification).count() == 4 and db.session.get(Notification, api["row_ids"]["admin"]).status == "Unread"
        assert db.session.query(AuditLog).count() == 0


@pytest.mark.parametrize("event_name", ["assignment", "threat", "vulnerability", "security", "system"])
@pytest.mark.parametrize("failure", [None, "notification", "audit"])
def test_real_generation_rules_and_source_atomicity(api, event_name, failure):
    with app.app_context():
        engine = db.engine
        asset = Asset(name="Alert asset", asset_type="Server", ip_address="198.51.100.1", department="Test", owner="Fixture", criticality="Low")
        db.session.add(asset); db.session.flush(); asset_id = asset.id
        incident = Incident(title="Alert incident", description="Fixture", category="Test", severity="High", reporter_id=api["ids"]["employee"], asset_id=asset.id, status="Open")
        db.session.add(incident); db.session.commit(); incident_id = incident.id
    path, payload, method = {
        "assignment": (f"/incidents/{incident_id}/assign", {"analyst_id": api["ids"]["analyst"]}, "put"),
        "threat": ("/threats", {"threat_type": "Domain", "threat_value": "notify.example.test", "description": "Test", "severity": "High", "source": "Test"}, "post"),
        "vulnerability": ("/vulnerabilities", {"title": "Test", "description": "Test", "cve_identifier": "CVE-1900-1001", "cvss_score": 8, "severity": "High", "asset_id": asset_id, "discovery_source": "Test"}, "post"),
        "security": ("/logs", {"user_id": api["ids"]["admin"], "action": "TEST_ALERT", "description": "Test", "severity": "Critical", "related_service": "Test"}, "post"),
        "system": (f'/users/{api["ids"]["employee"]}/role', {"role": ROLES["analyst"]}, "put")}[event_name]
    matched = 0
    def fail(_conn, _cursor, statement, parameters, _context, _many):
        nonlocal matched
        if failure and statement.startswith("INSERT INTO " + ("notification" if failure == "notification" else "audit_log")):
            matched += 1
            # The first security insert is the requested log, not its success audit.
            if event_name == "security" and failure == "audit" and matched == 1:
                return
            raise IntegrityError(statement, parameters, Exception("Isolated failure"))
    event.listen(engine, "before_cursor_execute", fail)
    try:
        response = getattr(api["client"], method)(PREFIX + path, json=payload, headers=api["headers"]["admin"])
        assert response.status_code == (503 if failure else (201 if method == "post" else 200)), response.json
    finally: event.remove(engine, "before_cursor_execute", fail)
    with app.app_context():
        rows = db.session.query(Notification).filter(Notification.id > 4).all()
        expected_type = {"assignment": "Incident Assignment", "threat": "Threat Alert", "vulnerability": "Vulnerability Alert", "security": "Security Alert", "system": "System Notification"}[event_name]
        expected_ids = {api["ids"]["analyst"]} if event_name == "assignment" else ({api["ids"]["admin"], api["ids"]["analyst"]} if event_name in ("threat", "vulnerability") else {api["ids"]["admin"]})
        assert {r.user_id for r in rows} == (set() if failure else expected_ids)
        assert all(r.notification_type == expected_type and r.status == "Unread" and r.read_at is None for r in rows)
        if failure:
            assert db.session.query(AuditLog).count() == db.session.query(Threat).count() == db.session.query(Vulnerability).count() == 0
            assert db.session.get(Incident, incident_id).assigned_analyst_id is None
            assert db.session.get(User, api["ids"]["employee"]).role == ROLES["employee"]


@pytest.mark.parametrize("kind", ["Threat Alert", "Vulnerability Alert"])
@pytest.mark.parametrize("severity", ["Low", "Medium", "High", "Critical"])
def test_alert_threshold_and_inactive_recipient_exclusion(api, kind, severity):
    with app.app_context():
        db.session.get(User, api["ids"]["analyst"]).account_status = "Inactive"; db.session.commit()
        NotificationService.alert_record(kind, 1, severity); db.session.commit()
        rows = db.session.query(Notification).filter(Notification.id > 4).all()
        assert [r.user_id for r in rows] == ([api["ids"]["admin"]] if severity in ("High", "Critical") else [])


def test_concurrent_read_keeps_one_timestamp_and_audit(tmp_path):
    script = '''
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import secrets
from flask_jwt_extended import create_access_token
import app as m
with m.app.app_context():
 m.db.create_all()
 u=m.User(full_name='U',username='concurrent',email='c@example.test',department='Test',role='Regular Employee/User',account_status='Active',password_hash=secrets.token_urlsafe(32))
 m.db.session.add(u);m.db.session.flush()
 n=m.Notification(user_id=u.id,title='N',message='Test',notification_type='System Notification',severity='Low',status='Unread')
 m.db.session.add(n);m.db.session.commit();identifier=n.id;token=create_access_token(identity=str(u.id))
barrier=Barrier(2);original=m.notification_access
def coordinated(i):
 result=original(i);barrier.wait(timeout=10);return result
m.notification_access=coordinated
def read(i):
 with m.app.test_client() as c:
  r=c.put('/Fatima-Bazzoun-Zeina/notifications/'+str(identifier)+'/read',headers={'Authorization':'Bearer '+token})
  assert r.status_code==200,r.json
  return r.json['notification']['read_at']
with ThreadPoolExecutor(max_workers=2) as pool: dates=list(pool.map(read,range(2)))
assert dates[0]==dates[1] and dates[0]
with m.app.app_context(): assert m.db.session.query(m.AuditLog).count()==1
'''
    result = subprocess.run([sys.executable, "-c", script], cwd=Path(__file__).resolve().parents[1],
        env=dict(os.environ, SQLALCHEMY_DATABASE_URI="sqlite:///" + (tmp_path / "concurrent-notify.db").as_posix(), JWT_SECRET_KEY=secrets.token_urlsafe(32)),
        capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("kind", ["threat", "vulnerability"])
@pytest.mark.parametrize("failure", [None, "business", "notification", "audit"])
def test_source_updates_generate_alerts_atomically(api, kind, failure):
    with app.app_context():
        engine = db.engine
        asset = Asset(name="Update asset", asset_type="Server", ip_address="198.51.100.2", department="Test", owner="Fixture", criticality="Low")
        db.session.add(asset); db.session.flush()
        if kind == "threat":
            row = Threat(threat_type="Domain", threat_value="updates.example.test", description="Test", severity="Low", source="Test")
        else:
            row = Vulnerability(title="Test", description="Test", cve_identifier="CVE-1900-1001", cvss_score=2, severity="Low", asset_id=asset.id, discovery_source="Test", status="Open")
        db.session.add(row); db.session.commit(); identifier = row.id
    target = {"business": "UPDATE " + kind, "notification": "INSERT INTO notification", "audit": "INSERT INTO audit_log"}.get(failure)
    def fail(_conn, _cursor, statement, parameters, _context, _many):
        if target and statement.startswith(target): raise IntegrityError(statement, parameters, Exception("Isolated failure"))
    event.listen(engine, "before_cursor_execute", fail)
    try:
        response = api["client"].put(PREFIX + f"/{'threats' if kind == 'threat' else 'vulnerabilities'}/{identifier}",
                                    json={"severity": "Critical"}, headers=api["headers"]["admin"])
        assert response.status_code == (200 if failure is None else (409 if failure == "business" else 503))
    finally: event.remove(engine, "before_cursor_execute", fail)
    with app.app_context():
        assert db.session.query(Notification).count() == (6 if failure is None else 4)
        assert db.session.query(AuditLog).count() == (1 if failure is None else 0)
        assert db.session.get(Threat if kind == "threat" else Vulnerability, identifier).severity == ("Critical" if failure is None else "Low")


def test_assignment_reassignment_and_noop_notification_rules(api):
    with app.app_context():
        asset = Asset(name="A", asset_type="Server", ip_address="198.51.100.3", department="Test", owner="Test", criticality="Low")
        db.session.add(asset); db.session.flush()
        incident = Incident(title="Test", description="Test", category="Test", severity="Low", reporter_id=api["ids"]["employee"], asset_id=asset.id, status="Open")
        db.session.add(incident)
        other = User(full_name="Other analyst", username="notify_other", email="other@notify.example.test", department="Test", role=ROLES["analyst"], account_status="Active", password_hash=secrets.token_urlsafe(32))
        db.session.add(other); db.session.commit(); identifier, other_id = incident.id, other.id
    path = PREFIX + f"/incidents/{identifier}/assign"
    for analyst_id, status in ((api["ids"]["analyst"], 200), (api["ids"]["analyst"], 409), (other_id, 200)):
        assert api["client"].put(path, json={"analyst_id": analyst_id}, headers=api["headers"]["admin"]).status_code == status
    with app.app_context():
        generated = db.session.query(Notification).filter(Notification.id > 4).all()
        assert {r.user_id for r in generated} == {api["ids"]["analyst"], other_id} and len(generated) == 2


@pytest.mark.parametrize("status", ["Inactive", "Suspended"])
def test_disabled_recipient_can_retain_notification_but_cannot_read(api, status):
    with app.app_context():
        db.session.get(User, api["ids"]["employee"]).account_status = status; db.session.commit()
    assert api["client"].post(PREFIX + "/notifications", json=body(api), headers=api["headers"]["admin"]).status_code == 201
    assert send(api, "user", "employee").status_code == 401


def test_admin_marks_other_recipient_and_query_is_rejected(api):
    path = PREFIX + f'/notifications/{api["row_ids"]["employee"]}/read'
    assert api["client"].put(path + "?status=Read", headers=api["headers"]["admin"]).status_code == 400
    assert api["client"].put(path, headers=api["headers"]["admin"]).status_code == 200


@pytest.mark.parametrize("level,expected", [("Information", None), ("Warning", "Medium"), ("Error", "High"), ("Critical", "Critical")])
def test_security_log_alert_mapping(api, level, expected):
    response = api["client"].post(PREFIX + "/logs", headers=api["headers"]["admin"],
        json={"user_id": api["ids"]["admin"], "action": "TEST", "description": "Test", "severity": level, "related_service": "Test"})
    assert response.status_code == 201
    with app.app_context():
        generated = db.session.query(Notification).filter(Notification.id > 4).all()
        assert [r.severity for r in generated] == ([expected] if expected else [])
        assert all(r.user_id == api["ids"]["admin"] and r.notification_type == "Security Alert" for r in generated)


def test_permission_denial_is_fail_closed_when_audit_unavailable(api):
    with app.app_context(): engine = db.engine
    def fail(_conn, _cursor, statement, parameters, _context, _many):
        if statement.startswith("INSERT INTO audit_log"): raise IntegrityError(statement, parameters, Exception("Isolated failure"))
    event.listen(engine, "before_cursor_execute", fail)
    try: assert send(api, "delete", "employee").status_code == 503
    finally: event.remove(engine, "before_cursor_execute", fail)
    with app.app_context(): assert db.session.query(Notification).count() == 4
