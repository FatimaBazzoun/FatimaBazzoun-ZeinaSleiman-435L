"""Local-only tests; all operations use isolated SQLite, never the live database."""
from datetime import datetime, timedelta, timezone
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
from app import app, db, Threat, User

PREFIX = "/Fatima-Bazzoun-Zeina/threats"
ROLES = {"admin": "Security Administrator", "analyst": "Security Analyst", "auditor": "Auditor", "employee": "Regular Employee/User"}
OPERATIONS = {
    "create": ("post", "", {"admin"}),
    "list": ("get", "", {"admin", "analyst", "auditor"}),
    "one": ("get", "/{id}", {"admin", "analyst", "auditor"}),
    "search": ("get", "/search?severity=High", {"admin", "analyst"}),
    "update": ("put", "/{id}", {"admin"}),
    "delete": ("delete", "/{id}", {"admin"}),
}


@pytest.fixture
def api():
    app.config["TESTING"] = True
    with app.app_context():
        assert str(db.engine.url) == "sqlite://", "Refusing non-isolated test database"
        db.drop_all()
        db.create_all()
        hashed = generate_password_hash(secrets.token_urlsafe(24), method="pbkdf2:sha256:1")
        users = {key: User(full_name=key, username="threat_" + key, email=key + "@threat.example.test",
                           department="Security", role=role, account_status="Active", password_hash=hashed)
                 for key, role in ROLES.items()}
        db.session.add_all(users.values())
        base = Threat(threat_type="Domain", threat_value="baseline.example.test", description="Baseline indicator",
                      severity="High", source="Local exercise")
        db.session.add(base)
        db.session.commit()
        ids = {key: user.id for key, user in users.items()}
        tokens = {key: create_access_token(identity=str(user.id)) for key, user in users.items()}
        threat_id = base.id
    yield dict(client=app.test_client(), ids=ids, tokens=tokens, threat_id=threat_id,
               headers={key: {"Authorization": "Bearer " + token} for key, token in tokens.items()})
    with app.app_context():
        db.session.remove()
        db.drop_all()


def body(**changes):
    result = dict(threat_type="IP Address", threat_value="198.51.100.71", description="Disposable verification indicator",
                  severity="Medium", source="Local exercise")
    result.update(changes)
    return result


def send(api, operation, role="admin", headers=None):
    method, path, _ = OPERATIONS[operation]
    kwargs = dict(headers=api["headers"][role] if headers is None else headers)
    if operation == "create":
        kwargs["json"] = body()
    elif operation == "update":
        kwargs["json"] = {"description": "Updated evidence", "severity": "Critical", "source": "Rechecked"}
    return getattr(api["client"], method)(PREFIX + path.format(id=api["threat_id"]), **kwargs)


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("operation", OPERATIONS)
def test_all_roles_all_endpoints(api, role, operation):
    expected = (201 if operation == "create" else 200) if role in OPERATIONS[operation][2] else 403
    assert send(api, operation, role).status_code == expected


@pytest.mark.parametrize("failure", ["missing", "malformed", "expired", "signature", "refresh", "missing_user", "huge", "huge_binding", "bad_binding", "unicode_binding", "integer_identity", "null_identity"])
@pytest.mark.parametrize("operation", OPERATIONS)
def test_jwt_failures_for_each_endpoint(api, failure, operation):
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
                key = secrets.token_urlsafe(32) if failure == "signature" else app.config["JWT_SECRET_KEY"]
                token = pyjwt.encode(claims, key, algorithm="HS256")
            headers = {"Authorization": "Bearer " + token}
    assert send(api, operation, headers=headers).status_code == 401


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("status", ["Inactive", "Suspended"])
def test_disabled_accounts_cannot_use_any_endpoint(api, operation, role, status):
    with app.app_context():
        db.session.get(User, api["ids"][role]).account_status = status
        db.session.commit()
    assert send(api, operation, role).status_code == 401


@pytest.mark.parametrize("kind,value,canonical", [
    ("IP Address", "198.51.100.20", "198.51.100.20"),
    ("ip address", "2001:0db8:0:0:0:0:0:1", "2001:db8::1"),
    ("Domain", "EVIDENCE.Example.Test.", "evidence.example.test"),
    ("Domain", "xn--bcher-kva.example.test", "xn--bcher-kva.example.test"),
    ("File Hash", "A" * 32, "a" * 32), ("File Hash", "B" * 40, "b" * 40), ("File Hash", "C" * 64, "c" * 64),
    ("Malware Signature", "Sample:Test-Signature", "Sample:Test-Signature"),
    ("Other Indicators", "Unusual process creation", "Unusual process creation"),
])
@pytest.mark.parametrize("severity", ["Low", "Medium", "High", "Critical"])
def test_supported_types_severities_and_dates(api, kind, value, canonical, severity):
    start = datetime.now(timezone.utc)
    response = api["client"].post(PREFIX, headers=api["headers"]["admin"], json=body(threat_type=kind, threat_value=value, severity=severity))
    assert response.status_code == 201, response.json
    result = response.json["threat"]
    assert result["threat_value"] == canonical and result["severity"] == severity
    assert result["date_added"].endswith("Z")
    assert datetime.fromisoformat(result["date_added"].replace("Z", "+00:00")) >= start
    assert set(result) == {"id", "threat_type", "threat_value", "description", "severity", "source", "date_added"}


@pytest.mark.parametrize("kind,first,duplicate", [
    ("Domain", "DUP.example.test", "dup.example.test."),
    ("IP Address", "2001:db8::1", "2001:0db8:0:0:0:0:0:1"),
    ("File Hash", "A" * 64, "a" * 64),
    ("Malware Signature", "Exact Signature", "Exact Signature"),
    ("Other Indicators", "Odd Behaviour", "Odd Behaviour"),
])
def test_canonical_pair_uniqueness(api, kind, first, duplicate):
    assert api["client"].post(PREFIX, headers=api["headers"]["admin"], json=body(threat_type=kind, threat_value=first)).status_code == 201
    response = api["client"].post(PREFIX, headers=api["headers"]["admin"], json=body(threat_type=kind, threat_value=duplicate))
    assert response.status_code == 409
    with app.app_context():
        assert db.session.query(Threat).count() == 2


@pytest.mark.parametrize("field", ["threat_type", "threat_value", "description", "severity", "source"])
def test_missing_required_fields(api, field):
    data = body()
    data.pop(field)
    response = api["client"].post(PREFIX, headers=api["headers"]["admin"], json=data)
    assert response.status_code == 400 and field in response.json["error"]


INVALID = [{field: value} for field in ("threat_type", "threat_value", "description", "severity", "source")
           for value in (None, "", " ", 1, True, [], {})]
INVALID += [{"threat_type": "Unsupported"}, {"severity": "Urgent"}, {"description": "x" * 10001},
            {"source": "x" * 201}, {"source": "bad\nsource"}, {"description": "bad\x00text"},
            {"id": 3}, {"date_added": "2000-01-01"}, {"role": "Security Administrator"}]
INVALID += [dict(threat_type="IP Address", threat_value=value) for value in
            ("999.1.1.1", "198.51.100.1/24", "[2001:db8::1]", "fe80::1%eth0", "0127.0.0.1")]
INVALID += [dict(threat_type="Domain", threat_value=value) for value in
            ("https://example.test", "example.test/path", "localhost", "bad..test", "-bad.test", "bad-.test",
             "bad_name.test", "198.51.100.1", "a" * 64 + ".test", "a." * 127 + "test", "example.test..", "example.test:443", "é.example.test")]
INVALID += [dict(threat_type="File Hash", threat_value=value) for value in ("a" * 31, "g" * 32, "0x" + "a" * 32, "a" * 128)]


@pytest.mark.parametrize("changes", INVALID)
def test_invalid_creation_has_no_side_effects(api, changes):
    response = api["client"].post(PREFIX, headers=api["headers"]["admin"], json=body(**changes))
    assert response.status_code == 400, response.json
    with app.app_context():
        assert db.session.query(Threat).count() == 1


@pytest.mark.parametrize("method,path", [("post", ""), ("put", "/{id}")])
@pytest.mark.parametrize("data", ["{broken", "[]", "null", '"text"', "123", "{}", ""])
def test_malformed_or_nonobject_json(api, method, path, data):
    response = getattr(api["client"], method)(PREFIX + path.format(id=api["threat_id"]), headers=api["headers"]["admin"], data=data, content_type="application/json")
    assert response.status_code == 400


def test_successful_update_preserves_identity_and_creation_date(api):
    before = send(api, "one").json
    response = send(api, "update")
    assert response.status_code == 200
    result = response.json["threat"]
    for field in ("id", "threat_type", "threat_value", "date_added"):
        assert result[field] == before[field]
    assert result["severity"] == "Critical" and result["source"] == "Rechecked"
    assert send(api, "one").json == result


@pytest.mark.parametrize("changes", [{"threat_type": "IP Address"}, {"threat_value": "changed"}, {"date_added": "2020"}, {"id": 7},
                                     {"severity": "Urgent"}, {"description": ""}, {"source": None}, {"description": "x" * 10001},
                                     {"source": "x" * 201}, {"source": "bad\nsource"}, {"severity": "High"}])
def test_invalid_update_and_noop_leave_record_unchanged(api, changes):
    before = send(api, "one").json
    response = api["client"].put(PREFIX + f'/{api["threat_id"]}', headers=api["headers"]["admin"], json=changes)
    assert response.status_code == 400
    assert send(api, "one").json == before


@pytest.mark.parametrize("resource_id", [0, 999999, 2**64])
@pytest.mark.parametrize("method", ["get", "put", "delete"])
def test_missing_or_out_of_range_resources(api, resource_id, method):
    response = getattr(api["client"], method)(PREFIX + f"/{resource_id}", headers=api["headers"]["admin"], json={"severity": "Low"})
    assert response.status_code == 404


@pytest.mark.parametrize("query", ["threat_type=Domain", "threat_value=BASELINE", "severity=High", "source=exercise", "threat_type=Domain&severity=High&source=Local", ""])
def test_search_filters_and_combination(api, query):
    response = api["client"].get(PREFIX + "/search?" + query, headers=api["headers"]["analyst"])
    assert response.status_code == 200 and [row["id"] for row in response.json] == [api["threat_id"]]


@pytest.mark.parametrize("query", ["threat_type=File%20Hash", "severity=Low", "source=missing", "threat_value=%25", "threat_value=_", "threat_value=%27%20OR%201%3D1--"])
def test_search_no_match_and_literal_sql_metacharacters(api, query):
    response = api["client"].get(PREFIX + "/search?" + query, headers=api["headers"]["analyst"])
    assert response.status_code == 200 and response.json == []


@pytest.mark.parametrize("query", ["unknown=x", "source=", "severity=Urgent", "threat_type=Unsupported", "source=x&source=y", "source=%0A", "source=" + "x" * 201, "threat_value=" + "x" * 2049])
def test_invalid_search(api, query):
    assert api["client"].get(PREFIX + "/search?" + query, headers=api["headers"]["admin"]).status_code == 400


def test_role_claim_does_not_grant_privileges(api):
    with app.app_context():
        db.session.get(User, api["ids"]["admin"]).role = "Regular Employee/User"
        db.session.commit()
    for operation in OPERATIONS:
        assert send(api, operation).status_code == 403


@pytest.mark.parametrize("operation", ["create", "update", "delete"])
def test_integrity_error_rolls_back(api, operation):
    before = send(api, "one").json
    with app.app_context():
        engine = db.engine
    def fail(_conn, _cursor, statement, parameters, _context, _many):
        if statement.upper().startswith(("INSERT INTO THREAT", "UPDATE THREAT", "DELETE FROM THREAT")):
            raise IntegrityError(statement, parameters, Exception("isolated forced failure"))
    event.listen(engine, "before_cursor_execute", fail)
    try:
        assert send(api, operation).status_code == 409
    finally:
        event.remove(engine, "before_cursor_execute", fail)
    assert send(api, "one").json == before
    with app.app_context():
        assert db.session.query(Threat).count() == 1


def test_delete_preserves_users_and_respects_future_reference(api):
    with app.app_context():
        db.session.execute(db.text("CREATE TABLE _test_threat_reference(threat_id INTEGER REFERENCES threat(id) ON DELETE RESTRICT)"))
        db.session.execute(db.text("INSERT INTO _test_threat_reference VALUES (:id)"), {"id": api["threat_id"]})
        db.session.commit()
    try:
        assert send(api, "delete").status_code == 409
    finally:
        with app.app_context():
            db.session.execute(db.text("DROP TABLE _test_threat_reference"))
            db.session.commit()
    assert send(api, "delete").status_code == 200
    assert send(api, "one").status_code == 404
    assert send(api, "list").json == []
    with app.app_context():
        assert db.session.query(User).count() == 4


def test_database_enforces_unique_pair_and_enums(api):
    with app.app_context():
        base = db.session.get(Threat, api["threat_id"])
        for values in (dict(threat_type="Domain", threat_value=base.threat_value, severity="Low"),
                       dict(threat_type="Bad", threat_value="value", severity="Low"),
                       dict(threat_type="Domain", threat_value="another.example.test", severity="Urgent")):
            db.session.add(Threat(**values, description="DB constraint test", source="Test"))
            with pytest.raises(IntegrityError):
                db.session.commit()
            db.session.rollback()


def test_concurrent_duplicate_creation(tmp_path):
    script = '''
from concurrent.futures import ThreadPoolExecutor
import secrets
from flask_jwt_extended import create_access_token
from app import app, db, Threat, User
app.config['TESTING']=True
with app.app_context():
    db.create_all()
    u=User(full_name='Admin',username='parallel',email='parallel@example.test',department='Test',
           role='Security Administrator',account_status='Active',password_hash=secrets.token_urlsafe(32))
    db.session.add(u);db.session.commit();token=create_access_token(identity=str(u.id))
def create(i):
    with app.test_client() as c:
        r=c.post('/Fatima-Bazzoun-Zeina/threats',headers={'Authorization':'Bearer '+token},
                 json=dict(threat_type='Domain',threat_value='same.example.test',description='Concurrent',severity='Low',source='Test'))
        return r.status_code
with ThreadPoolExecutor(max_workers=2) as pool:
    assert sorted(pool.map(create,range(2)))==[201,409]
with app.app_context():
    assert db.session.query(Threat).count()==1
'''
    environment = dict(os.environ, SQLALCHEMY_DATABASE_URI="sqlite:///" + (tmp_path / "concurrent.db").as_posix(), JWT_SECRET_KEY=secrets.token_urlsafe(32))
    result = subprocess.run([sys.executable, "-c", script], env=environment, cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
