"""
Pytest suite for service 7 - Vulnerability Management (Sprint II).
Author: Zeina Sleiman
"""
import pytest

import app as sprint1
from conftest import PREFIX
from zeina_services.s2 import indexing

URL = PREFIX + "/vulnerabilities"
NEW = {"title": "Outdated TLS library", "description": "The library accepts weak ciphers.",
       "cve_identifier": "cve-2026-44444", "cvss_score": 8.1, "severity": "high",
       "asset_id": 2, "discovery_source": "Internal scan"}
LIFECYCLE = ("Under Investigation", "In Progress", "Resolved", "Closed")


def create(api, tokens, **changes):
    return api.post(URL, headers=tokens["admin"], json={**NEW, **changes})


# ---------- create ----------

def test_create_returns_201_and_normalized_fields(api, tokens):
    response = create(api, tokens)
    body = response.get_json()["vulnerability"]
    assert response.status_code == 201
    assert body["cve_identifier"] == "CVE-2026-44444" and body["severity"] == "High"
    assert body["status"] == "Open" and body["resolved_at"] is None


def test_create_high_severity_notifies_the_security_team(api, tokens):
    create(api, tokens)
    with sprint1.app.app_context():
        rows = sprint1.db.session.execute(sprint1.db.select(sprint1.Notification)).scalars().all()
        assert {row.notification_type for row in rows} == {"Vulnerability Alert"} and len(rows) == 2


def test_create_low_severity_sends_no_notification(api, tokens):
    create(api, tokens, severity="Low")
    with sprint1.app.app_context():
        assert sprint1.db.session.execute(sprint1.db.select(sprint1.Notification)).first() is None


def test_create_is_written_to_the_audit_log(api, tokens):
    create(api, tokens)
    logs = api.get(PREFIX + "/logs", headers=tokens["admin"]).get_json()
    assert any(row["action"] == "VULNERABILITY_CREATED" for row in logs)


@pytest.mark.parametrize("changes, message", [
    ({"cve_identifier": "CVE-26-1"}, "Invalid cve_identifier"),
    ({"cvss_score": 10.5}, "cvss_score"),
    ({"cvss_score": "9"}, "cvss_score"),
    ({"cvss_score": True}, "cvss_score"),
    ({"severity": "Extreme"}, "severity"),
    ({"asset_id": 9999}, "asset_id"),
    ({"asset_id": "1"}, "asset_id"),
    ({"title": "   "}, "title"),
    ({"title": "x" * 201}, "too long"),
    ({"status": "Closed"}, "Unsupported"),
])
def test_create_with_invalid_field_is_400(api, tokens, changes, message):
    response = create(api, tokens, **changes)
    assert response.status_code == 400 and message in response.get_json()["error"]


def test_create_with_missing_fields_names_them(api, tokens):
    response = api.post(URL, headers=tokens["admin"], json={"title": "Only a title"})
    assert response.status_code == 400 and "cve_identifier" in response.get_json()["error"]


@pytest.mark.parametrize("body", ([], "text", None))
def test_create_with_non_object_body_is_400(api, tokens, body):
    response = api.post(URL, headers=tokens["admin"], json=body)
    assert response.status_code == 400


# ---------- read and search ----------

def test_list_returns_all_rows_in_id_order(api, tokens):
    rows = api.get(URL, headers=tokens["auditor"]).get_json()
    assert [row["id"] for row in rows] == list(range(1, 17))


def test_get_one_returns_the_row(api, tokens):
    response = api.get(URL + "/3", headers=tokens["analyst"])
    assert response.status_code == 200 and response.get_json()["cve_identifier"] == "CVE-2026-10002"


def test_get_missing_row_is_404(api, tokens):
    response = api.get(URL + "/9999", headers=tokens["admin"])
    assert response.status_code == 404 and response.get_json() == {"error": "Vulnerability not found"}


@pytest.mark.parametrize("query, check", [
    ("severity=critical", lambda row: row["severity"] == "Critical"),
    ("status=Open", lambda row: row["status"] == "Open"),
    ("asset_id=1", lambda row: row["asset_id"] == 1),
    ("cve_identifier=cve-2026-10005", lambda row: row["cve_identifier"] == "CVE-2026-10005"),
    ("severity=High&status=Open", lambda row: (row["severity"], row["status"]) == ("High", "Open")),
])
def test_search_filters(api, tokens, query, check):
    rows = api.get(f"{URL}/search?{query}", headers=tokens["analyst"]).get_json()
    assert rows and all(check(row) for row in rows)


def test_search_without_match_returns_empty_list(api, tokens):
    response = api.get(URL + "/search?cve_identifier=CVE-2020-0001", headers=tokens["admin"])
    assert response.status_code == 200 and response.get_json() == []


@pytest.mark.parametrize("query", ("owner=me", "severity=Extreme", "status=Done", "asset_id=0",
                                   "asset_id=abc", "cve_identifier=bad", "severity=Low&severity=High"))
def test_search_with_invalid_filter_is_400(api, tokens, query):
    assert api.get(f"{URL}/search?{query}", headers=tokens["admin"]).status_code == 400


# ---------- update and lifecycle ----------

def test_full_lifecycle_sets_resolution_date(api, tokens):
    for status in LIFECYCLE:
        response = api.put(URL + "/1", headers=tokens["analyst"], json={"status": status})
        assert response.status_code == 200, response.get_json()
    body = response.get_json()["vulnerability"]
    assert body["status"] == "Closed" and body["resolved_at"] is not None


def test_skipping_a_lifecycle_step_is_409(api, tokens):
    response = api.put(URL + "/1", headers=tokens["admin"], json={"status": "Resolved"})
    assert response.status_code == 409 and "Invalid transition" in response.get_json()["error"]


def test_closed_vulnerability_cannot_change_status(api, tokens):
    response = api.put(URL + "/5", headers=tokens["admin"], json={"status": "Open"})
    assert response.status_code == 409


def test_update_description_and_score(api, tokens):
    response = api.put(URL + "/1", headers=tokens["admin"], json={"description": "Updated text", "cvss_score": 3})
    body = response.get_json()["vulnerability"]
    assert response.status_code == 200 and body["description"] == "Updated text" and body["cvss_score"] == 3.0


@pytest.mark.parametrize("body", ({}, {"title": "read only"}, {"cvss_score": -1}, {"status": "Done"},
                                  {"resolved_at": "2026-01-01T00:00:00Z"}, {"resolved_at": "yesterday"}))
def test_update_with_invalid_body_is_400(api, tokens, body):
    assert api.put(URL + "/1", headers=tokens["admin"], json=body).status_code == 400


def test_update_without_a_real_change_is_400(api, tokens):
    response = api.put(URL + "/1", headers=tokens["admin"], json={"description": "Seeded vulnerability for search and analytics."})
    assert response.status_code == 400 and response.get_json() == {"error": "No vulnerability changes supplied"}


def test_update_missing_row_is_404(api, tokens):
    assert api.put(URL + "/9999", headers=tokens["admin"], json={"status": "Open"}).status_code == 404


# ---------- delete ----------

def test_delete_removes_the_row(api, tokens):
    assert api.delete(URL + "/2", headers=tokens["admin"]).status_code == 200
    assert api.get(URL + "/2", headers=tokens["admin"]).status_code == 404


def test_delete_missing_row_is_404(api, tokens):
    assert api.delete(URL + "/9999", headers=tokens["admin"]).status_code == 404


# ---------- authentication and authorization ----------

@pytest.mark.parametrize("method, path", [("get", ""), ("post", ""), ("get", "/1"), ("put", "/1"),
                                          ("delete", "/1"), ("get", "/search")])
def test_every_route_needs_a_token(api, method, path):
    response = getattr(api, method)(URL + path)
    assert response.status_code == 401 and response.get_json() == {"error": "Authentication required"}


@pytest.mark.parametrize("role, method, path", [
    ("employee", "get", ""), ("employee", "get", "/1"), ("employee", "get", "/search"),
    ("analyst", "post", ""), ("auditor", "post", ""), ("auditor", "put", "/1"),
    ("analyst", "delete", "/1"), ("auditor", "delete", "/1"),
])
def test_role_without_permission_is_403(api, tokens, role, method, path):
    response = getattr(api, method)(URL + path, headers=tokens[role], json=NEW)
    assert response.status_code == 403
    assert api.get(URL, headers=tokens["admin"]).get_json().__len__() == 16


def test_token_of_a_disabled_account_is_401(api, tokens):
    with sprint1.app.app_context():
        user = sprint1.db.session.execute(sprint1.db.select(sprint1.User).filter_by(username="analyst1")).scalar_one()
        user.account_status = "Disabled"
        sprint1.db.session.commit()
    response = api.get(URL, headers=tokens["analyst"])
    assert response.status_code == 401 and response.get_json() == {"error": "Invalid or inactive account"}


# ---------- failure handling ----------

def test_unexpected_error_is_500_without_internal_detail(api, tokens):
    response = api.get(URL, headers={**tokens["admin"], "X-Simulate-Fault": "internal"})
    assert response.status_code == 500 and response.get_json()["error"] == "Internal server error"
    assert "hunter2" not in response.get_data(as_text=True)


def test_database_failure_is_503_with_retry_after(api, tokens):
    response = api.get(URL, headers={**tokens["admin"], "X-Simulate-Fault": "unavailable"})
    assert response.status_code == 503 and response.headers["Retry-After"] == "30"


def test_audit_storage_failure_stops_the_change_with_503(api, tokens):
    with sprint1.app.app_context(), sprint1.db.engine.begin() as connection:
        connection.exec_driver_sql("CREATE TRIGGER block_audit BEFORE INSERT ON audit_log "
                                   "BEGIN SELECT RAISE(ABORT, 'audit storage failure'); END")
    response = create(api, tokens)
    assert response.status_code == 503 and "audit" in response.get_json()["error"].lower()
    with sprint1.app.app_context(), sprint1.db.engine.begin() as connection:
        connection.exec_driver_sql("DROP TRIGGER block_audit")
    assert len(api.get(URL, headers=tokens["admin"]).get_json()) == 16


def test_vulnerabilities_container_hides_other_services(api, tokens, only_service):
    only_service("vulnerabilities")
    assert api.get(URL, headers=tokens["admin"]).status_code == 200
    for path in ("/playbooks", "/reports/summary", "/users"):
        response = api.get(PREFIX + path, headers=tokens["admin"])
        assert response.status_code == 404 and response.get_json() == {"error": "Resource not found"}


# ---------- Enhancement: Database Indexing ----------

SEARCH_SQL = "SELECT * FROM vulnerability WHERE severity = 'High' AND status = 'Open' ORDER BY id"


def test_indexes_exist_after_start(api):
    with sprint1.app.app_context():
        names = indexing.index_names(sprint1.db.engine)
    assert set(indexing.VULNERABILITY_INDEXES) <= set(names)


def test_search_uses_the_composite_index(api):
    with sprint1.app.app_context():
        plan = " ".join(indexing.query_plan(sprint1.db.engine, SEARCH_SQL))
    assert "ix_vulnerability_severity_status" in plan and "SCAN vulnerability" not in plan


def test_search_scans_the_table_without_the_indexes(api):
    with sprint1.app.app_context():
        indexing.drop_vulnerability_indexes(sprint1.db.engine)
        plan = " ".join(indexing.query_plan(sprint1.db.engine, SEARCH_SQL))
        assert "ix_vulnerability_severity_status" not in plan and "SCAN" in plan
        indexing.create_vulnerability_indexes(sprint1.db.engine)


def test_results_are_the_same_with_and_without_indexes(api, tokens):
    path = URL + "/search?severity=High&status=Open"
    indexed = api.get(path, headers=tokens["admin"]).get_json()
    with sprint1.app.app_context():
        indexing.drop_vulnerability_indexes(sprint1.db.engine)
    assert api.get(path, headers=tokens["admin"]).get_json() == indexed


def test_creating_the_indexes_twice_is_safe(api):
    with sprint1.app.app_context():
        indexing.create_vulnerability_indexes(sprint1.db.engine)
        indexing.create_vulnerability_indexes(sprint1.db.engine)
        assert indexing.index_names(sprint1.db.engine).count("ix_vulnerability_status") == 1
