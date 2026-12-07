"""Pytest suite - Service 3: Incident Management. Author: Zeina Sleiman"""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import event

from app.extensions import db
from app.models import (INCIDENT_STATUSES, STATUS_TRANSITIONS, AuditLog, Incident,
                        Notification)

NEW_INCIDENT = {"title": "Malware on HR workstation", "description": "Antivirus flagged a trojan.",
                "category": "malware infection", "severity": "high", "affected_asset": 2}
LIFECYCLE = ["Under Investigation", "Mitigated", "Resolved", "Closed"]


@pytest.fixture
def assigned(client, auth):
    """Incident 1 assigned to analyst1 (user id 2)."""
    assert client.put("/incidents/1/assign", json={"analyst_id": 2}, headers=auth("admin")).status_code == 200
    return 1


# ---- unit tests: lifecycle business rule -----------------------------------
def test_status_transitions_form_one_forward_chain():
    status, seen = "Open", ["Open"]
    while STATUS_TRANSITIONS[status]:
        status = STATUS_TRANSITIONS[status]
        seen.append(status)
    assert tuple(seen) == INCIDENT_STATUSES and STATUS_TRANSITIONS["Closed"] is None


# ---- create ----------------------------------------------------------------
def test_create_incident_as_regular_user(client, auth, app):
    response = client.post("/incidents", json={**NEW_INCIDENT, "reporter": "admin"}, headers=auth("user1"))
    assert response.status_code == 201
    incident = response.get_json()["incident"]
    assert incident["status"] == "Open" and incident["severity"] == "High"
    assert incident["reporter_username"] == "user1"          # a regular user cannot name another reporter
    assert incident["asset_name"] == "HR Workstation 07"


def test_admin_can_name_reporter_and_critical_is_logged_as_critical(client, auth, app):
    body = {**NEW_INCIDENT, "severity": "Critical", "reporter": "user2"}
    response = client.post("/incidents", json=body, headers=auth("admin"))
    assert response.get_json()["incident"]["reporter_username"] == "user2"
    assert AuditLog.query.filter_by(action_performed="INCIDENT_CREATED").one().severity_level == "Critical"
    assert client.post("/incidents", json={**NEW_INCIDENT, "reporter": 7}, headers=auth("admin")).status_code == 201
    assert client.post("/incidents", json={**NEW_INCIDENT, "reporter": "ghost"}, headers=auth("admin")).status_code == 404


@pytest.mark.parametrize("change,status", [
    ({"severity": "Urgent"}, 400), ({"category": "Aliens"}, 400), ({"affected_asset": "abc"}, 400),
    ({"affected_asset": True}, 400), ({"affected_asset": 999}, 404), ({"title": "t" * 151}, 400),
    ({"title": "  "}, 400), ({"affected_asset": None}, 400)])
def test_create_incident_rejects_invalid_input(client, auth, change, status):
    response = client.post("/incidents", json={**NEW_INCIDENT, **change}, headers=auth("user1"))
    assert response.status_code == status
    assert Incident.query.count() == 1


def test_create_incident_role_rules(client, auth):
    assert client.post("/incidents", json=NEW_INCIDENT).status_code == 401
    assert client.post("/incidents", json=NEW_INCIDENT, headers=auth("analyst1")).status_code == 403
    assert client.post("/incidents", json=NEW_INCIDENT, headers=auth("auditor1")).status_code == 403


# ---- read ------------------------------------------------------------------
def test_list_incidents_role_rules_and_query_count(client, auth, app):
    headers, statements = auth("auditor1"), []
    event.listen(db.engine, "before_cursor_execute", lambda c, cur, sql, *a: statements.append(sql))
    response = client.get("/incidents", headers=headers)
    assert response.status_code == 200 and response.get_json()["count"] == 1
    assert len(statements) == 2              # token user + one SELECT with JOINs
    assert client.get("/incidents", headers=auth("user1")).status_code == 403


def test_get_incident_ownership_rules(client, auth, assigned):
    assert client.get("/incidents/1", headers=auth("user1")).status_code == 200       # reporter
    assert client.get("/incidents/1", headers=auth("user2")).status_code == 403       # not the reporter
    assert client.get("/incidents/1", headers=auth("analyst1")).status_code == 200    # assigned analyst
    assert client.get("/incidents/1", headers=auth("analyst2")).status_code == 403    # other analyst
    assert client.get("/incidents/1", headers=auth("auditor1")).get_json()["incident"]["investigation_notes"] == []
    assert client.get("/incidents/999", headers=auth("admin")).status_code == 404


# ---- assign ----------------------------------------------------------------
def test_assign_creates_notification_and_audit_log(client, auth, app, assigned):
    notification = Notification.query.one()
    assert notification.user_id == 2 and notification.status == "Unread"
    assert db.session.get(Incident, 1).assigned_analyst_id == 2
    assert AuditLog.query.filter_by(action_performed="INCIDENT_ASSIGNED").count() == 1


@pytest.mark.parametrize("body,status", [
    ({"analyst_id": 4}, 400),        # not an analyst
    ({"analyst_id": 999}, 404), ({"analyst_id": "two"}, 400), ({}, 400), ({"other": 1}, 400)])
def test_assign_rejects_invalid_analyst(client, auth, body, status):
    assert client.put("/incidents/1/assign", json=body, headers=auth("admin")).status_code == status


def test_assign_rules_for_role_inactive_analyst_and_closed_incident(client, auth, app):
    assert client.put("/incidents/1/assign", json={"analyst_id": 2}, headers=auth("analyst1")).status_code == 403
    assert client.put("/incidents/999/assign", json={"analyst_id": 2}, headers=auth("admin")).status_code == 404
    client.put("/users/6", json={"account_status": "Inactive"}, headers=auth("admin"))
    assert client.put("/incidents/1/assign", json={"analyst_id": 6}, headers=auth("admin")).status_code == 400
    db.session.get(Incident, 1).status = "Closed"
    db.session.commit()
    assert client.put("/incidents/1/assign", json={"analyst_id": 2}, headers=auth("admin")).status_code == 400


# ---- status lifecycle ------------------------------------------------------
def test_full_lifecycle_sets_resolution_date_and_then_locks(client, auth, app, assigned):
    analyst = auth("analyst1")
    for status in LIFECYCLE:
        response = client.put("/incidents/1/status", json={"status": status.lower()}, headers=analyst)
        assert response.status_code == 200 and response.get_json()["incident"]["status"] == status
    assert db.session.get(Incident, 1).resolution_date is not None
    closed = client.put("/incidents/1/status", json={"status": "Open"}, headers=analyst)
    assert closed.status_code == 400 and "already Closed" in closed.get_json()["message"]


@pytest.mark.parametrize("requested", ["Mitigated", "Resolved", "Closed", "Open"])
def test_skipping_or_repeating_a_step_is_rejected(client, auth, assigned, requested):
    response = client.put("/incidents/1/status", json={"status": requested}, headers=auth("admin"))
    assert response.status_code == 400
    assert response.get_json()["details"]["allowed_next_status"] == "Under Investigation"


def test_status_update_errors(client, auth, assigned):
    assert client.put("/incidents/1/status", json={"status": "Paused"}, headers=auth("admin")).status_code == 400
    assert client.put("/incidents/1/status", json={}, headers=auth("admin")).status_code == 400
    assert client.put("/incidents/1/status", json={"status": "Under Investigation"},
                      headers=auth("analyst2")).status_code == 403
    assert client.put("/incidents/1/status", json={"status": "Under Investigation"},
                      headers=auth("user1")).status_code == 403
    assert client.put("/incidents/999/status", json={"status": "Closed"}, headers=auth("admin")).status_code == 404


# ---- investigation notes ---------------------------------------------------
def test_add_note_and_read_it_back_in_order(client, auth, assigned):
    for text in ("First finding", "Second finding"):
        response = client.post("/incidents/1/notes", json={"note_content": f"  {text} "}, headers=auth("analyst1"))
        assert response.status_code == 201 and response.get_json()["note"]["analyst_username"] == "analyst1"
    notes = client.get("/incidents/1", headers=auth("admin")).get_json()["incident"]["investigation_notes"]
    assert [n["note_content"] for n in notes] == ["First finding", "Second finding"]


def test_add_note_errors(client, auth, assigned):
    assert client.post("/incidents/1/notes", json={"note_content": " "}, headers=auth("analyst1")).status_code == 400
    assert client.post("/incidents/1/notes", json={"note_content": "x" * 5001}, headers=auth("analyst1")).status_code == 400
    assert client.post("/incidents/1/notes", json={"note_content": "x"}, headers=auth("analyst2")).status_code == 403
    assert client.post("/incidents/1/notes", json={"note_content": "x"}, headers=auth("user1")).status_code == 403
    assert client.post("/incidents/999/notes", json={"note_content": "x"}, headers=auth("admin")).status_code == 404


# ---- Sprint II: security data analytics ------------------------------------
@pytest.fixture
def history(app):
    """Four more incidents with known severity, status, asset and resolution time."""
    now = datetime.now(timezone.utc)
    rows = [("Critical", "Open", 1, 1, None, None), ("Critical", "Resolved", 1, 2, 6, 2),
            ("High", "Closed", 2, 3, 12, 2), ("Low", "Under Investigation", 1, 40, None, 2)]
    for severity, status, asset_id, days_ago, hours_to_resolve, analyst in rows:
        created = now - timedelta(days=days_ago)
        db.session.add(Incident(
            title=f"{severity} {status}", description="generated", category="Data Leakage",
            severity=severity, status=status, reporter_id=4, asset_id=asset_id,
            assigned_analyst_id=analyst, creation_date=created,
            resolution_date=created + timedelta(hours=hours_to_resolve) if hours_to_resolve else None))
    db.session.commit()


def test_analytics_aggregates_all_incidents(client, auth, history):
    response = client.get("/incidents/analytics", headers=auth("auditor1"))
    assert response.status_code == 200
    body = response.get_json()
    assert body["total_incidents"] == 5 and body["open_incidents"] == 3
    assert body["by_severity"] == {"Low": 1, "Medium": 1, "High": 1, "Critical": 2}
    assert body["by_status"]["Mitigated"] == 0 and body["by_status"]["Closed"] == 1
    assert body["by_category"]["Data Leakage"] == 4 and body["by_category"]["Other"] == 0
    assert body["open_critical_incidents"] == 1 and body["unassigned_open_incidents"] == 2
    assert body["most_affected_assets"][0] == {"asset_id": 1, "asset_name": "Finance DB Server",
                                               "criticality_level": "Critical", "incidents": 4}
    assert body["resolution"] == {"resolved_incidents": 2, "mean_hours_to_resolve": 9.0}
    assert sum(day["incidents"] for day in body["daily_trend"]) == 5


def test_analytics_window_and_top_parameters(client, auth, history):
    body = client.get("/incidents/analytics?days=7&top=1", headers=auth("analyst1")).get_json()
    assert body["window_days"] == 7 and body["total_incidents"] == 4       # the 40-day-old one is excluded
    assert len(body["most_affected_assets"]) == 1


def test_analytics_with_no_incidents_returns_zeroes(client, auth, app):
    Incident.query.delete()
    db.session.commit()
    body = client.get("/incidents/analytics", headers=auth("admin")).get_json()
    assert body["total_incidents"] == 0 and body["most_affected_assets"] == []
    assert body["resolution"] == {"resolved_incidents": 0, "mean_hours_to_resolve": None}


@pytest.mark.parametrize("query", ["days=0", "days=3651", "days=abc", "top=0", "top=51", "group=team"])
def test_analytics_rejects_invalid_parameters(client, auth, query):
    assert client.get(f"/incidents/analytics?{query}", headers=auth("admin")).status_code == 400


def test_analytics_access_control(client, auth):
    assert client.get("/incidents/analytics").status_code == 401
    assert client.get("/incidents/analytics", headers=auth("user1")).status_code == 403


# ---- Sprint II enhancement: Database Indexing --------------------------------
OPEN_CRITICAL_SQL = ("SELECT count(*) FROM incidents WHERE severity = 'Critical' "
                     "AND status IN ('Open', 'Under Investigation', 'Mitigated')")


def _plan(sql):
    return " ".join(row[3] for row in db.session.execute(db.text("EXPLAIN QUERY PLAN " + sql)).all())


def test_incident_indexes_exist(app):
    names = {row[0] for row in db.session.execute(db.text(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'incidents'")).all()}
    assert {"ix_incidents_status_severity", "ix_incidents_creation_date", "ix_incidents_asset_id"} <= names


def test_open_critical_count_uses_the_status_severity_index(app):
    plan = _plan(OPEN_CRITICAL_SQL)
    assert "ix_incidents_status_severity" in plan and "SCAN incidents" not in plan


def test_date_window_uses_the_creation_date_index(app):
    plan = _plan("SELECT count(*) FROM incidents WHERE creation_date >= '2026-01-01'")
    assert "ix_incidents_creation_date" in plan


def test_query_scans_the_table_when_the_index_is_removed(app):
    db.session.execute(db.text("DROP INDEX ix_incidents_status_severity"))
    assert "SCAN incidents" in _plan(OPEN_CRITICAL_SQL)


def test_indexes_are_added_to_a_database_made_before_sprint_two(app):
    from app.models.incident import ensure_incident_indexes
    db.session.execute(db.text("DROP INDEX ix_incidents_creation_date"))
    db.session.commit()
    ensure_incident_indexes(db.engine)
    ensure_incident_indexes(db.engine)                      # second call must be safe
    assert "ix_incidents_creation_date" in _plan("SELECT count(*) FROM incidents WHERE creation_date >= '2026-01-01'")


def test_analytics_numbers_do_not_change_without_the_indexes(client, auth, app):
    with_indexes = client.get("/incidents/analytics", headers=auth("admin")).get_json()
    for name in ("ix_incidents_status_severity", "ix_incidents_creation_date", "ix_incidents_asset_id"):
        db.session.execute(db.text(f"DROP INDEX {name}"))
    db.session.commit()
    without = client.get("/incidents/analytics", headers=auth("admin")).get_json()
    assert with_indexes == without
