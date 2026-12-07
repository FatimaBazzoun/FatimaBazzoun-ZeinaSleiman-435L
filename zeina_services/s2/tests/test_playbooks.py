"""
Pytest suite for service 9 - Security Playbooks and Response Automation (Sprint II).
Author: Zeina Sleiman
"""
import pytest

import app as sprint1
from conftest import PREFIX, SETTINGS
from zeina_services.s2.service import disable_eager_playbook_actions, enable_eager_playbook_actions

URL = PREFIX + "/playbooks"
ACTION = PREFIX + "/actions"
NEW = {"name": "Ransomware response", "description": "Isolate, collect evidence, restore.",
       "incident_category": "Malware", "severity": "critical"}


def start(api, tokens, action_id, user_id=2):
    return api.put(f"{ACTION}/{action_id}/status", headers=tokens["analyst"],
                   json={"status": "In Progress", "assigned_user_id": user_id})


def complete(api, tokens, action_id):
    return api.put(f"{ACTION}/{action_id}/status", headers=tokens["analyst"], json={"status": "Completed"})


# ---------- playbooks ----------

def test_create_playbook_returns_201(api, tokens):
    response = api.post(URL, headers=tokens["admin"], json=NEW)
    body = response.get_json()["playbook"]
    assert response.status_code == 201 and body["severity"] == "Critical"
    assert body["created_by"] == 1 and body["actions"] == []


@pytest.mark.parametrize("body", [
    {}, {"name": "Only a name"}, {**NEW, "extra": 1}, {**NEW, "severity": "Extreme"},
    {**NEW, "name": ""}, {**NEW, "name": "x" * 201}, {**NEW, "incident_category": 5}, [],
])
def test_create_playbook_with_invalid_body_is_400(api, tokens, body):
    response = api.post(URL, headers=tokens["admin"], json=body)
    assert response.status_code == 400 and "error" in response.get_json()


def test_list_returns_playbooks_with_ordered_actions(api, tokens):
    rows = api.get(URL, headers=tokens["auditor"]).get_json()
    assert [row["id"] for row in rows] == [1, 2, 3]
    assert all([action["step_number"] for action in row["actions"]] == [1, 2, 3, 4] for row in rows)


def test_get_one_includes_action_history(api, tokens):
    start(api, tokens, 1)
    body = api.get(URL + "/1", headers=tokens["analyst"]).get_json()
    assert body["action_history"][0]["event"] == "UPDATED"
    assert body["action_history"][0]["changes"]["after"]["assigned_username"] == "analyst1"


def test_get_missing_playbook_is_404(api, tokens):
    response = api.get(URL + "/9999", headers=tokens["admin"])
    assert response.status_code == 404 and response.get_json() == {"error": "Playbook not found"}


def test_delete_playbook_keeps_execution_history(api, tokens):
    start(api, tokens, 1)
    response = api.delete(URL + "/1", headers=tokens["admin"])
    assert response.status_code == 200 and "history retained" in response.get_json()["message"]
    assert api.get(URL + "/1", headers=tokens["admin"]).status_code == 404
    with sprint1.app.app_context():
        events = sprint1.db.session.execute(sprint1.db.select(sprint1.ActionExecutionHistory.event).where(
            sprint1.ActionExecutionHistory.playbook_id == 1)).scalars().all()
    assert events.count("DELETED") == 4 and "UPDATED" in events


def test_delete_missing_playbook_is_404(api, tokens):
    assert api.delete(URL + "/9999", headers=tokens["admin"]).status_code == 404


def test_execution_history_cannot_be_changed(api, tokens):
    start(api, tokens, 1)
    with sprint1.app.app_context():
        with pytest.raises(Exception, match="immutable"):
            with sprint1.db.engine.begin() as connection:
                connection.exec_driver_sql("DELETE FROM action_execution_history")


# ---------- response actions ----------

def test_add_action_returns_201_and_records_history(api, tokens):
    response = api.post(URL + "/1/actions", headers=tokens["analyst"],
                        json={"action_description": "Notify the data owner", "step_number": 5})
    assert response.status_code == 201 and response.get_json()["action"]["status"] == "Pending"
    history = api.get(URL + "/1", headers=tokens["admin"]).get_json()["action_history"]
    assert history[-1]["event"] == "CREATED"


@pytest.mark.parametrize("body", [
    {}, {"action_description": "No step"}, {"action_description": "", "step_number": 9},
    {"action_description": "Bad step", "step_number": 0}, {"action_description": "Bad step", "step_number": "5"},
    {"action_description": "Extra", "step_number": 9, "status": "Completed"},
])
def test_add_action_with_invalid_body_is_400(api, tokens, body):
    assert api.post(URL + "/1/actions", headers=tokens["admin"], json=body).status_code == 400


def test_add_action_with_used_step_number_is_409(api, tokens):
    response = api.post(URL + "/1/actions", headers=tokens["admin"],
                        json={"action_description": "Duplicate", "step_number": 2})
    assert response.status_code == 409 and "already exists" in response.get_json()["error"]


def test_add_action_to_missing_playbook_is_404(api, tokens):
    response = api.post(URL + "/9999/actions", headers=tokens["admin"],
                        json={"action_description": "Nothing", "step_number": 1})
    assert response.status_code == 404


def test_action_lifecycle_sets_completion_date(api, tokens):
    assert start(api, tokens, 1).status_code == 200
    response = complete(api, tokens, 1)
    body = response.get_json()["action"]
    assert response.status_code == 200 and body["status"] == "Completed" and body["completed_at"] is not None


def test_start_without_assigned_user_is_400(api, tokens):
    response = api.put(ACTION + "/1/status", headers=tokens["analyst"], json={"status": "In Progress"})
    assert response.status_code == 400 and "assigned" in response.get_json()["error"]


@pytest.mark.parametrize("user_id", (3, 4, 9999, "2"))
def test_assigned_user_must_be_active_staff(api, tokens, user_id):
    assert start(api, tokens, 1, user_id).status_code == 400


def test_later_step_cannot_start_before_earlier_steps_complete(api, tokens):
    response = start(api, tokens, 2)
    assert response.status_code == 409 and "lower-numbered" in response.get_json()["error"]


def test_skipping_in_progress_is_409(api, tokens):
    response = api.put(ACTION + "/1/status", headers=tokens["admin"],
                       json={"status": "Completed", "assigned_user_id": 1})
    assert response.status_code == 409 and "Invalid transition" in response.get_json()["error"]


def test_completed_action_cannot_change_status(api, tokens):
    start(api, tokens, 1), complete(api, tokens, 1)
    assert api.put(ACTION + "/1/status", headers=tokens["admin"], json={"status": "Pending"}).status_code == 409


def test_earlier_step_cannot_be_added_after_work_started(api, tokens):
    api.post(URL + "/1/actions", headers=tokens["admin"], json={"action_description": "Step ten", "step_number": 10})
    for action_id in (1, 2, 3, 4):
        start(api, tokens, action_id), complete(api, tokens, action_id)
    response = api.post(URL + "/1/actions", headers=tokens["admin"],
                        json={"action_description": "Too late", "step_number": 3})
    assert response.status_code == 409


def test_assignment_sends_a_notification_to_the_user(api, tokens):
    start(api, tokens, 1)
    with sprint1.app.app_context():
        rows = sprint1.db.session.execute(sprint1.db.select(sprint1.Notification)).scalars().all()
    assert [(row.user_id, row.title) for row in rows] == [(2, "Response action assigned")]


@pytest.mark.parametrize("body", ({}, {"priority": 1}, {"status": "Done"},
                                  {"completed_at": "2026-01-01T00:00:00Z"}, {"completed_at": 5}))
def test_update_action_with_invalid_body_is_400(api, tokens, body):
    assert api.put(ACTION + "/1/status", headers=tokens["admin"], json=body).status_code == 400


def test_update_missing_action_is_404(api, tokens):
    response = api.put(ACTION + "/9999/status", headers=tokens["admin"], json={"status": "In Progress"})
    assert response.status_code == 404 and response.get_json() == {"error": "Response action not found"}


# ---------- authentication and authorization ----------

@pytest.mark.parametrize("method, path", [("get", URL), ("post", URL), ("get", URL + "/1"), ("delete", URL + "/1"),
                                          ("post", URL + "/1/actions"), ("put", ACTION + "/1/status")])
def test_every_route_needs_a_token(api, method, path):
    response = getattr(api, method)(path)
    assert response.status_code == 401 and response.get_json() == {"error": "Authentication required"}


@pytest.mark.parametrize("role, method, path", [
    ("employee", "get", URL), ("employee", "get", URL + "/1"), ("analyst", "post", URL),
    ("auditor", "post", URL), ("analyst", "delete", URL + "/1"), ("auditor", "delete", URL + "/1"),
    ("auditor", "post", URL + "/1/actions"), ("employee", "put", ACTION + "/1/status"),
])
def test_role_without_permission_is_403(api, tokens, role, method, path):
    response = getattr(api, method)(path, headers=tokens[role], json=NEW)
    assert response.status_code == 403
    assert len(api.get(URL, headers=tokens["admin"]).get_json()) == 3


# ---------- failure handling ----------

def test_unexpected_error_is_500_without_internal_detail(api, tokens):
    response = api.get(URL, headers={**tokens["admin"], "X-Simulate-Fault": "internal"})
    assert response.status_code == 500 and response.get_json()["error"] == "Internal server error"
    assert "hunter2" not in response.get_data(as_text=True)


def test_database_failure_is_503_with_retry_after(api, tokens):
    response = api.get(URL, headers={**tokens["admin"], "X-Simulate-Fault": "unavailable"})
    assert response.status_code == 503 and response.headers["Retry-After"] == "30"


def test_history_storage_failure_stops_the_change_with_503(api, tokens):
    with sprint1.app.app_context(), sprint1.db.engine.begin() as connection:
        connection.exec_driver_sql("CREATE TRIGGER block_history BEFORE INSERT ON action_execution_history "
                                   "BEGIN SELECT RAISE(ABORT, 'history storage failure'); END")
    response = start(api, tokens, 1)
    assert response.status_code == 503 and "history unavailable" in response.get_json()["error"]
    with sprint1.app.app_context(), sprint1.db.engine.begin() as connection:
        connection.exec_driver_sql("DROP TRIGGER block_history")
    assert api.get(URL + "/1", headers=tokens["admin"]).get_json()["actions"][0]["status"] == "Pending"


def test_playbooks_container_hides_other_services(api, tokens, only_service):
    only_service("playbooks")
    assert api.get(URL, headers=tokens["admin"]).status_code == 200
    assert start(api, tokens, 1).status_code == 200
    for path in ("/vulnerabilities", "/reports/summary", "/logs"):
        assert api.get(PREFIX + path, headers=tokens["admin"]).status_code == 404


# ---------- optimization: actions of all playbooks in one query ----------

def statements_for_list(api, tokens, count_queries):
    with count_queries() as statements:
        rows = api.get(URL, headers=tokens["admin"]).get_json()
    return rows, [text for text in statements if "response_action" in text]


def test_list_reads_all_actions_with_one_statement(api, tokens, count_queries):
    rows, action_statements = statements_for_list(api, tokens, count_queries)
    assert len(rows) == 3 and len(action_statements) == 1


def test_list_without_the_optimization_uses_one_statement_per_playbook(api, tokens, count_queries):
    disable_eager_playbook_actions(sprint1, sprint1.app.config["S2_EAGER_LISTENER"])
    try:
        slow_rows, action_statements = statements_for_list(api, tokens, count_queries)
        assert len(action_statements) == 3
    finally:
        sprint1.app.config["S2_EAGER_LISTENER"] = enable_eager_playbook_actions(sprint1)
    fast_rows, _ = statements_for_list(api, tokens, count_queries)
    assert fast_rows == slow_rows and SETTINGS["EAGER_PLAYBOOK_ACTIONS"]
