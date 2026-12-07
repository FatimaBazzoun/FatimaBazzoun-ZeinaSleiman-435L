"""
Pytest suite for service 6 - Security Reports (Sprint II).
Author: Zeina Sleiman
"""
import pytest

import app as sprint1
from conftest import PREFIX
from security_reports import ReportSourceError
from zeina_services.s2 import analytics
from zeina_services.s2.service import PrefetchedClient

REPORTS = ("summary", "incidents", "assets", "threats", "vulnerabilities", "activity")


# ---------- valid requests ----------

@pytest.mark.parametrize("kind", REPORTS)
def test_each_report_returns_200_for_administrator(api, tokens, kind):
    response = api.get(f"{PREFIX}/reports/{kind}", headers=tokens["admin"])
    assert response.status_code == 200
    assert response.get_json()["generated_at"].endswith("Z")


def test_summary_counts_match_seed_data(api, tokens):
    body = api.get(PREFIX + "/reports/summary", headers=tokens["auditor"]).get_json()
    assert (body["users"], body["assets"], body["incidents"], body["threats"]) == (4, 6, 12, 8)
    assert body["open_incidents"] == 3 and body["critical_threats"] == 2
    assert len(body["recent_security_activities"]) <= 10


def test_incident_report_groups_add_up_to_total(api, tokens):
    body = api.get(PREFIX + "/reports/incidents", headers=tokens["admin"]).get_json()
    assert sum(body["incidents_by_severity"].values()) == body["total_incidents"] == 12
    assert sum(body["incidents_by_status"].values()) == 12


def test_vulnerability_report_counts_critical_rows(api, tokens):
    body = api.get(PREFIX + "/reports/vulnerabilities", headers=tokens["admin"]).get_json()
    assert body["total_vulnerabilities"] == 16 and body["critical_vulnerabilities"] == 4
    assert body["vulnerabilities_by_status"]["Open"] == 4


def test_asset_report_counts_by_type(api, tokens):
    body = api.get(PREFIX + "/reports/assets", headers=tokens["admin"]).get_json()
    assert body["total_assets"] == 6 and set(body["assets_by_type"].values()) == {1}


def test_activity_report_counts_logins(api, tokens):
    api.post(PREFIX + "/users/login", json={"username": "admin1", "password": "wrong-password"})
    body = api.get(PREFIX + "/reports/activity", headers=tokens["admin"]).get_json()
    assert body["failed_login_attempts"] == 1 and body["login_attempts"] == 5


def test_report_reflects_new_vulnerability(api, tokens):
    created = api.post(PREFIX + "/vulnerabilities", headers=tokens["admin"], json={
        "title": "New", "description": "d", "cve_identifier": "CVE-2026-55555", "cvss_score": 9.9,
        "severity": "Critical", "asset_id": 1, "discovery_source": "Audit"})
    assert created.status_code == 201
    body = api.get(PREFIX + "/reports/vulnerabilities", headers=tokens["admin"]).get_json()
    assert body["total_vulnerabilities"] == 17 and body["critical_vulnerabilities"] == 5


# ---------- authentication and authorization ----------

@pytest.mark.parametrize("kind", REPORTS + ("analytics",))
def test_report_without_token_is_401(api, kind):
    response = api.get(f"{PREFIX}/reports/{kind}")
    assert response.status_code == 401 and response.get_json() == {"error": "Authentication required"}


def test_report_with_damaged_token_is_401(api):
    response = api.get(PREFIX + "/reports/summary", headers={"Authorization": "Bearer not.a.token"})
    assert response.status_code == 401 and response.get_json() == {"error": "Invalid authentication token"}


@pytest.mark.parametrize("role", ("analyst", "employee"))
@pytest.mark.parametrize("kind", ("summary", "analytics"))
def test_report_is_403_for_roles_without_permission(api, tokens, role, kind):
    response = api.get(f"{PREFIX}/reports/{kind}", headers=tokens[role])
    assert response.status_code == 403
    assert response.get_json() == {"error": "Forbidden: insufficient permissions"}


def test_rejected_report_access_is_written_to_the_audit_log(api, tokens):
    api.get(PREFIX + "/reports/summary", headers=tokens["analyst"])
    logs = api.get(PREFIX + "/logs", headers=tokens["admin"]).get_json()
    assert any(row["action"] == "UNAUTHORIZED_ACCESS" and row["related_service"] == "Security Reports" for row in logs)


# ---------- invalid input and failure handling ----------

def test_report_with_query_parameter_is_400(api, tokens):
    response = api.get(PREFIX + "/reports/summary?limit=5", headers=tokens["admin"])
    assert response.status_code == 400 and "do not accept" in response.get_json()["error"]


def test_report_with_request_body_is_400(api, tokens):
    response = api.get(PREFIX + "/reports/incidents", headers=tokens["admin"], json={"a": 1})
    assert response.status_code == 400


def test_unknown_report_is_404_json(api, tokens):
    response = api.get(PREFIX + "/reports/unknown", headers=tokens["admin"])
    assert response.status_code == 404 and response.get_json() == {"error": "Resource not found"}


def test_wrong_method_is_405_json(api, tokens):
    response = api.post(PREFIX + "/reports/summary", headers=tokens["admin"])
    assert response.status_code == 405 and "error" in response.get_json()


def test_unavailable_source_is_503_and_names_the_source(api, tokens, monkeypatch):
    def offline(self, source):
        raise ReportSourceError(source, "Required report source is unavailable")
    monkeypatch.setattr(sprint1.ReportAPIClient, "fetch", offline)
    response = api.get(PREFIX + "/reports/incidents", headers=tokens["admin"])
    assert response.status_code == 503
    assert response.get_json() == {"error": "Required report source is unavailable", "source": "incidents"}


def test_summary_reports_first_failed_source_like_sequential_code(api, tokens, monkeypatch):
    original = sprint1.ReportAPIClient.fetch

    def partial(self, source):
        if source in ("assets", "threats"):
            raise ReportSourceError(source, "Required report source is unavailable")
        return original(self, source)
    monkeypatch.setattr(sprint1.ReportAPIClient, "fetch", partial)
    response = api.get(PREFIX + "/reports/summary", headers=tokens["admin"])
    assert response.status_code == 503 and response.get_json()["source"] == "assets"


def test_incompatible_source_data_is_502(api, tokens, monkeypatch):
    monkeypatch.setattr(sprint1.ReportAPIClient, "fetch", lambda self, source: [{"id": 1, "severity": "Unknown", "status": "Open"}])
    response = api.get(PREFIX + "/reports/incidents", headers=tokens["admin"])
    assert response.status_code == 502 and response.get_json()["source"] == "incidents"


def test_unexpected_error_is_500_without_internal_detail(api, tokens):
    response = api.get(PREFIX + "/reports/summary", headers={**tokens["admin"], "X-Simulate-Fault": "internal"})
    body = response.get_json()
    assert response.status_code == 500 and body["error"] == "Internal server error"
    assert len(body["reference"]) == 12 and "hunter2" not in response.get_data(as_text=True)


def test_database_failure_is_503_with_retry_after(api, tokens):
    response = api.get(PREFIX + "/reports/summary", headers={**tokens["admin"], "X-Simulate-Fault": "unavailable"})
    assert response.status_code == 503 and response.headers["Retry-After"] == "30"
    assert "sqlite" not in response.get_data(as_text=True).lower()


def test_fault_header_is_ignored_when_fault_injection_is_off(api, tokens):
    sprint1.app.config["S2_SETTINGS"]["FAULT_INJECTION"] = False
    response = api.get(PREFIX + "/reports/incidents", headers={**tokens["admin"], "X-Simulate-Fault": "internal"})
    assert response.status_code == 200


# ---------- one service for each container ----------

def test_reports_container_hides_other_services(api, tokens, only_service):
    only_service("reports")
    assert api.get(PREFIX + "/vulnerabilities", headers=tokens["admin"]).status_code == 404
    assert api.post(PREFIX + "/users/login", json={}).status_code == 404
    # The route is served here; its sources are in another container, so the answer is 503, not 404.
    response = api.get(PREFIX + "/reports/analytics", headers=tokens["admin"])
    assert response.status_code == 503 and response.get_json()["source"] == "incidents"


# ---------- Enhancement: Security Data Analytics ----------

def test_analytics_totals_and_groups(api, tokens):
    body = api.get(PREFIX + "/reports/analytics", headers=tokens["auditor"]).get_json()
    assert body["window_days"] is None
    assert body["incidents"]["total"] == 12 and body["vulnerabilities"]["total"] == 16
    assert body["incidents"]["open"] == 8 and body["incidents"]["unassigned_open"] == 1
    assert sum(day["count"] for day in body["incidents"]["created_per_day"]) == 12
    assert body["vulnerabilities"]["open"] == 10
    assert sum(body["vulnerabilities"]["open_by_severity"].values()) == 10


def test_analytics_window_and_top_limit(api, tokens):
    body = api.get(PREFIX + "/reports/analytics?days=3&top=2", headers=tokens["admin"]).get_json()
    assert body["window_days"] == 3 and body["incidents"]["total"] < 12
    assert len(body["top_affected_assets"]) == 2
    first, second = body["top_affected_assets"]
    assert first["open_items"] >= second["open_items"]
    assert first["open_items"] == first["open_incidents"] + first["open_vulnerabilities"]
    assert first["asset_name"].startswith("asset-")


def test_analytics_resolution_times_are_positive(api, tokens):
    body = api.get(PREFIX + "/reports/analytics", headers=tokens["admin"]).get_json()
    assert body["incidents"]["mean_hours_to_resolve"] > 0
    assert body["vulnerabilities"]["mean_hours_to_remediate"] > 0
    assert 0 <= body["vulnerabilities"]["average_cvss_of_open"] <= 10
    assert body["vulnerabilities"]["oldest_open_age_days"] >= 1


@pytest.mark.parametrize("query", ("days=0", "days=366", "days=abc", "top=0", "top=21", "days=1&days=2", "limit=5"))
def test_analytics_invalid_parameters_are_400(api, tokens, query):
    response = api.get(f"{PREFIX}/reports/analytics?{query}", headers=tokens["admin"])
    assert response.status_code == 400 and "error" in response.get_json()


def test_analytics_source_failure_is_503(api, tokens, monkeypatch):
    def offline(self, source):
        raise ReportSourceError(source, "Required report source is unavailable")
    monkeypatch.setattr(sprint1.ReportAPIClient, "fetch", offline)
    response = api.get(PREFIX + "/reports/analytics", headers=tokens["admin"])
    assert response.status_code == 503 and response.get_json()["source"] == "incidents"


def test_analytics_with_no_records_returns_nulls_not_errors():
    class Empty:
        def records(self, _name):
            return []
    body = analytics.build_analytics(Empty(), None, 5)
    assert body["incidents"]["mean_hours_to_resolve"] is None
    assert body["vulnerabilities"]["average_cvss_of_open"] is None and body["top_affected_assets"] == []


def test_analytics_rejects_source_row_without_timezone():
    class Bad:
        def records(self, name):
            return [{"id": 1, "created_at": "2026-01-01T00:00:00", "severity": "Low", "status": "Open"}] if name == "incidents" else []
    with pytest.raises(ReportSourceError):
        analytics.build_analytics(Bad(), None, 5)


# ---------- optimization: report sources are read at the same time ----------

def test_prefetched_client_reads_each_source_once_and_keeps_order():
    calls = []

    class Client:
        def fetch(self, source):
            calls.append(source)
            return [source]
    client = PrefetchedClient(Client(), ("a", "b", "c"))
    assert [client.fetch(name) for name in ("c", "a", "b")] == [["c"], ["a"], ["b"]]
    assert sorted(calls) == ["a", "b", "c"]
    assert client.fetch("d") == ["d"]


def test_parallel_and_sequential_summary_give_the_same_report(api, tokens):
    parallel = api.get(PREFIX + "/reports/incidents", headers=tokens["admin"]).get_json()
    client = sprint1.ReportAPIClient(sprint1.app.config["REPORT_SERVICE_URLS"], tokens["admin"]["Authorization"])
    import security_reports
    sequential = security_reports.SecurityReportsService(client).generate("incidents")
    parallel.pop("generated_at"), sequential.pop("generated_at")
    assert parallel == sequential


def test_url_opener_is_built_once_and_still_refuses_redirects():
    import security_reports
    first, second = security_reports.build_opener(), security_reports.build_opener()
    assert first is second
    assert any(isinstance(handler, security_reports.NoReportRedirects) for handler in first.handlers)


# ---------- the real HTTP client against a small local source server ----------

@pytest.fixture()
def source_server():
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            status, kind, body = {
                "/ok": (200, "application/json", json.dumps([{"id": 1}])),
                "/users": (200, "application/json", json.dumps({"users": [{"id": 7}]})),
                "/text": (200, "text/plain", "hello"),
                "/broken": (200, "application/json", "{not json"),
                "/object": (200, "application/json", json.dumps({"id": 1})),
                "/down": (500, "application/json", "{}"),
                "/denied": (403, "application/json", "{}"),
                "/moved": (302, "application/json", "[]"),
            }[self.path]
            self.send_response(status)
            self.send_header("Content-Type", kind)
            if status == 302:
                self.send_header("Location", "/ok")
            self.end_headers()
            self.wfile.write(body.encode())
            self.server.seen = self.headers.get("Authorization")

        def log_message(self, *_args):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()


def real_client(server, path, source="incidents"):
    from conftest import REAL_FETCH
    client = sprint1.ReportAPIClient({source: f"http://127.0.0.1:{server.server_address[1]}{path}"}, "Bearer caller-token")
    return lambda: REAL_FETCH(client, source)


def test_http_client_returns_rows_and_forwards_the_caller_token(source_server):
    assert real_client(source_server, "/ok")() == [{"id": 1}]
    assert source_server.seen == "Bearer caller-token"
    assert real_client(source_server, "/users", "users")() == [{"id": 7}]


@pytest.mark.parametrize("path, status", [("/text", 502), ("/broken", 502), ("/object", 502),
                                          ("/down", 503), ("/denied", 502), ("/moved", 502)])
def test_http_client_maps_bad_source_answers(source_server, path, status):
    with pytest.raises(ReportSourceError) as error:
        real_client(source_server, path)()
    assert error.value.status == status and error.value.source == "incidents"


def test_http_client_reports_503_when_the_source_is_stopped(source_server):
    fetch = real_client(source_server, "/ok")
    source_server.shutdown()
    source_server.server_close()
    with pytest.raises(ReportSourceError) as error:
        fetch()
    assert error.value.status == 503


@pytest.mark.parametrize("url", ("", None, 5, "ftp://sources/api", "http://user:pw@sources/api", "http://sources/api?x=1"))
def test_http_client_refuses_unsafe_source_configuration(url):
    from conftest import REAL_FETCH
    client = sprint1.ReportAPIClient({"incidents": url}, "Bearer t")
    with pytest.raises(ReportSourceError) as error:
        REAL_FETCH(client, "incidents")
    assert error.value.status == 503
