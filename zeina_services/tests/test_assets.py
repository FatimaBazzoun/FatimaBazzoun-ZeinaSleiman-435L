"""Pytest suite - Service 2: Asset Management. Author: Zeina Sleiman"""
import pytest
from sqlalchemy import event

from app.errors import APIError
from app.extensions import db
from app.models import Asset, AuditLog
from app.services.assets import _like_escape, _resolve_owner
from app.validators import validate_int, validate_ip

NEW_ASSET = {"asset_name": "Core Switch 01", "asset_type": "network device", "ip_address": "10.0.0.1",
             "department": "IT", "owner": "admin", "criticality_level": "critical"}


# ---- unit tests ------------------------------------------------------------
@pytest.mark.parametrize("value", ["10.0.0.1", "255.255.255.255", "0.0.0.0", "2001:db8::1"])
def test_validate_ip_accepts_ipv4_and_ipv6(value):
    assert validate_ip(f" {value} ") == value


@pytest.mark.parametrize("value", ["256.1.1.1", "10.0.0", "abc", "10.0.0.1/24", ""])
def test_validate_ip_rejects_invalid(value):
    with pytest.raises(APIError, match="Invalid IP address"):
        validate_ip(value)


def test_validate_int_rules():
    assert validate_int("7", "id") == 7
    for bad in (True, "x", None, [1]):
        with pytest.raises(APIError, match="must be an integer"):
            validate_int(bad, "id")


def test_like_escape_makes_wildcards_literal():
    assert _like_escape(" 100%_done\\ ") == "100\\%\\_done\\\\"


def test_resolve_owner_by_id_username_and_missing(app):
    assert _resolve_owner(4).username == "user1"
    assert _resolve_owner(" USER1 ").user_id == 4
    for missing in (999, "ghost", True):
        with pytest.raises(APIError) as error:
            _resolve_owner(missing)
        assert error.value.status_code == 404


# ---- create ----------------------------------------------------------------
def test_create_asset_success_normalises_choices(client, auth, app):
    response = client.post("/assets", json=NEW_ASSET, headers=auth("admin"))
    assert response.status_code == 201
    asset = response.get_json()["asset"]
    assert (asset["asset_type"], asset["criticality_level"], asset["status"]) == ("Network Device", "Critical", "Active")
    assert asset["owner_username"] == "admin"
    assert AuditLog.query.filter_by(action_performed="ASSET_CREATED").count() == 1


@pytest.mark.parametrize("change,status", [
    ({"ip_address": "999.1.1.1"}, 400), ({"asset_type": "Toaster"}, 400),
    ({"criticality_level": "Extreme"}, 400), ({"status": "Lost"}, 400),
    ({"asset_name": "x" * 121}, 400), ({"asset_name": ""}, 400), ({"owner": "ghost"}, 404)])
def test_create_asset_rejects_invalid_input(client, auth, change, status):
    response = client.post("/assets", json={**NEW_ASSET, **change}, headers=auth("admin"))
    assert response.status_code == status
    assert Asset.query.count() == 2          # nothing was stored


def test_create_asset_requires_admin(client, auth):
    assert client.post("/assets", json=NEW_ASSET).status_code == 401
    for role in ("analyst1", "auditor1", "user1"):
        assert client.post("/assets", json=NEW_ASSET, headers=auth(role)).status_code == 403


# ---- read and search -------------------------------------------------------
def test_list_and_get_asset_role_rules(client, auth):
    listing = client.get("/assets", headers=auth("auditor1"))
    assert listing.status_code == 200 and listing.get_json()["count"] == 2
    assert client.get("/assets", headers=auth("analyst1")).status_code == 403
    detail = client.get("/assets/1", headers=auth("analyst1")).get_json()["asset"]
    assert detail["related_incidents"][0]["title"] == "Phishing email"
    assert client.get("/assets/1", headers=auth("user1")).status_code == 403
    assert client.get("/assets/999", headers=auth("admin")).status_code == 404


def test_list_assets_loads_owners_in_one_query(client, auth, app):
    headers, statements = auth("admin"), []
    event.listen(db.engine, "before_cursor_execute", lambda c, cur, sql, *a: statements.append(sql))
    assert client.get("/assets", headers=headers).status_code == 200
    assert len(statements) == 2              # 1 for the token's user, 1 for assets JOIN owners


def test_search_filters_and_validation(client, auth):
    def search(query, user="analyst1"):
        return client.get(f"/assets/search?{query}", headers=auth(user))
    assert search("asset_name=finance").get_json()["count"] == 1
    assert search("ip_address=10.0.").get_json()["count"] == 2
    assert search("department=hr&criticality_level=medium&status=active&asset_type=workstation").get_json()["count"] == 1
    assert search("asset_name=%25").get_json()["count"] == 0       # '%' is a literal, not a wildcard
    assert search("asset_name=zzz").get_json()["assets"] == []
    assert search("").status_code == 400
    assert search("colour=red").status_code == 400
    assert search("criticality_level=extreme").status_code == 400
    assert search("asset_name=x", "user1").status_code == 403


# ---- update and delete -----------------------------------------------------
def test_update_asset_returns_before_and_after(client, auth):
    changes = {"asset_name": "HR WS 7", "asset_type": "Server", "ip_address": "10.9.9.9", "owner": 7,
               "department": "People", "criticality_level": "High", "status": "Under Maintenance",
               "operating_system": "Windows 11", "location": "Floor 2"}
    response = client.put("/assets/2", json=changes, headers=auth("admin"))
    assert response.status_code == 200
    body = response.get_json()
    assert body["before"]["status"] == "Active" and body["after"]["status"] == "Under Maintenance"
    assert body["after"]["owner_username"] == "user2" and len(body["updated_fields"]) == 9


def test_update_asset_errors(client, auth):
    admin = auth("admin")
    assert client.put("/assets/2", json={"nothing": 1}, headers=admin).status_code == 400
    assert client.put("/assets/2", json={"asset_name": " "}, headers=admin).status_code == 400
    assert client.put("/assets/2", json={"ip_address": "bad"}, headers=admin).status_code == 400
    assert client.put("/assets/2", json={"owner": "ghost"}, headers=admin).status_code == 404
    assert client.put("/assets/999", json={"status": "Inactive"}, headers=admin).status_code == 404
    assert client.put("/assets/2", json={"status": "Inactive"}, headers=auth("auditor1")).status_code == 403


def test_delete_asset_rules(client, auth, app):
    admin = auth("admin")
    linked = client.delete("/assets/1", headers=admin)
    assert linked.status_code == 409 and linked.get_json()["details"]["related_incident_ids"] == [1]
    assert client.delete("/assets/2", headers=auth("analyst1")).status_code == 403
    assert client.delete("/assets/2", headers=admin).status_code == 200
    assert client.delete("/assets/2", headers=admin).status_code == 404
    assert db.session.get(Asset, 2) is None


# ---- Sprint II: status codes 500 / 503 and health checks -------------------
def test_unexpected_error_returns_500_without_internal_details(client, auth):
    response = client.get("/assets", headers={**auth("admin"), "X-Simulate-Fault": "internal"})
    assert response.status_code == 500
    body = response.get_json()
    assert body["message"] == "Internal server error" and len(body["details"]["reference"]) == 12
    assert "hunter2" not in response.get_data(as_text=True)
    assert "Traceback" not in response.get_data(as_text=True)


def test_database_failure_returns_503_with_retry_after(client, auth):
    response = client.get("/assets", headers={**auth("admin"), "X-Simulate-Fault": "unavailable"})
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "30"
    assert response.get_json()["details"] == {"dependency": "database"}
    assert "sqlite" not in response.get_data(as_text=True).lower()


def test_fault_header_is_ignored_when_fault_injection_is_off(client, auth, app):
    app.config["FAULT_INJECTION"] = False
    assert client.get("/assets", headers={**auth("admin"), "X-Simulate-Fault": "internal"}).status_code == 200


def test_unknown_route_and_wrong_method_are_json_errors(client):
    missing = client.get("/no-such-route")
    assert missing.status_code == 404 and missing.get_json()["status"] == "error"
    assert client.patch("/assets").status_code == 405


def test_health_is_public_and_ready_reports_database(client):
    health = client.get("/health")
    assert health.status_code == 200 and health.get_json()["state"] == "alive"
    ready = client.get("/ready")
    assert ready.status_code == 200
    assert ready.get_json()["checks"]["database"]["status"] == "up"


def test_ready_returns_503_when_database_is_down(client, app, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("connection string with password")
    monkeypatch.setattr(db.session, "execute", broken)
    response = client.get("/ready")
    assert response.status_code == 503
    body = response.get_json()
    assert body["state"] == "not ready" and body["checks"]["database"] == {"status": "down", "error": "RuntimeError"}
    assert "password" not in response.get_data(as_text=True)
    assert client.get("/health").status_code == 200          # liveness does not depend on the database


def test_ready_returns_503_when_a_dependency_is_unreachable(client, app):
    app.config["DEPENDENCY_URLS"] = {"users": "http://127.0.0.1:9/health"}
    app.config["DEPENDENCY_TIMEOUT_SECONDS"] = 0.5
    response = client.get("/ready")
    assert response.status_code == 503
    assert response.get_json()["checks"]["dependency:users"]["status"] == "down"
    assert "dependency:users" in response.get_json()["message"]


def test_only_selected_services_are_registered(tmp_path):
    from app import create_app
    database = (tmp_path / "single.db").as_posix()
    single = create_app({"ENV_NAME": "testing", "TESTING": True, "SERVICES": ("assets",),
                         "SQLALCHEMY_DATABASE_URI": "sqlite:///" + database})
    client = single.test_client()
    assert client.get("/assets").status_code == 401
    assert client.get("/incidents").status_code == 404
    assert client.get("/").get_json()["services"] == {"assets": "/assets  (Zeina Sleiman)"}
    with single.app_context():
        db.engine.dispose()
