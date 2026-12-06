"""
Service 3: Incident Management Service
Student: Zeina Sleiman

Routes
------
POST   /incidents                 - Zeina Sleiman - report an incident (Admin, Regular User)
GET    /incidents                 - Zeina Sleiman - list all incidents (Admin, Auditor)
GET    /incidents/<id>            - Zeina Sleiman - get one incident (all roles, with ownership rules)
PUT    /incidents/<id>/assign     - Zeina Sleiman - assign to an analyst (Admin)
PUT    /incidents/<id>/status     - Zeina Sleiman - advance lifecycle status (Admin, Analyst)
POST   /incidents/<id>/notes      - Zeina Sleiman - add investigation note (Admin, Analyst)
"""
from datetime import datetime, timedelta, timezone

from flask import Blueprint, g, jsonify, request
from sqlalchemy.orm import joinedload

from app.auth import ADMIN, ANALYST, AUDITOR, USER, audit, require_roles
from app.errors import APIError
from app.extensions import db
from app.models import (INCIDENT_CATEGORIES, INCIDENT_STATUSES, SEVERITY_LEVELS,
                        STATUS_TRANSITIONS, Asset, Incident, InvestigationNote,
                        Notification, User)
from app.validators import clean_string, get_json_body, require_fields, validate_choice, validate_int

SERVICE = "Incident Management"
incidents_bp = Blueprint("incidents", __name__, url_prefix="/incidents")


def _get_incident_or_404(incident_id):
    incident = db.session.get(Incident, incident_id)
    if incident is None:
        raise APIError("Incident not found", 404, {"incident_id": incident_id})
    return incident


# --------------------------------------------------------------------------
# 1. Create Incident  (POST /incidents)  - Zeina Sleiman
# --------------------------------------------------------------------------
@incidents_bp.post("")
@require_roles(ADMIN, USER, service=SERVICE)
def create_incident():
    """Zeina Sleiman - POST /incidents - report an incident"""
    data = get_json_body()
    f = require_fields(data, ["title", "description", "category", "severity",
                              "affected_asset"])

    # Reporter: regular users always report as themselves; admins may name a reporter
    reporter = g.user
    if g.user.role == ADMIN and data.get("reporter") not in (None, ""):
        rep = data["reporter"]
        reporter = (db.session.get(User, rep) if isinstance(rep, int) else
                    User.query.filter(db.func.lower(User.username) == str(rep).lower()).first())
        if reporter is None:
            raise APIError("Reporter user not found", 404, {"reporter": rep})

    # Affected asset is required by the spec and must reference an existing asset
    asset_id = validate_int(f["affected_asset"], "affected_asset")
    if db.session.get(Asset, asset_id) is None:
        raise APIError("Affected asset not found", 404, {"affected_asset": asset_id})

    incident = Incident(
        title=clean_string(f["title"], "title", 150),
        description=clean_string(f["description"], "description", 5000),
        category=validate_choice(f["category"], "category", INCIDENT_CATEGORIES),
        severity=validate_choice(f["severity"], "severity", SEVERITY_LEVELS),
        reporter_id=reporter.user_id,
        asset_id=asset_id,
        status="Open",
    )
    db.session.add(incident)
    db.session.flush()
    audit("INCIDENT_CREATED",
          f"Incident #{incident.incident_id} '{incident.title}' ({incident.severity}) "
          f"reported by '{reporter.username}'",
          SERVICE, "Critical" if incident.severity == "Critical" else "Information",
          g.user.user_id, commit=False)
    db.session.commit()
    return jsonify({"status": "success", "message": "Incident created successfully",
                    "incident": incident.to_dict()}), 201


# --------------------------------------------------------------------------
# 2. Retrieve All Incidents  (GET /incidents)  - Zeina Sleiman
# --------------------------------------------------------------------------
@incidents_bp.get("")
@require_roles(ADMIN, AUDITOR, service=SERVICE)
def get_all_incidents():
    """Zeina Sleiman - GET /incidents - list all incidents"""
    # Sprint II optimization 3: reporter, analyst and asset are loaded with JOINs
    # in the same SELECT. Before, to_dict() sent up to three queries per incident.
    incidents = (Incident.query
                 .options(joinedload(Incident.reporter), joinedload(Incident.assigned_analyst),
                          joinedload(Incident.asset))
                 .order_by(Incident.incident_id).all())
    return jsonify({"status": "success", "count": len(incidents),
                    "incidents": [i.to_dict() for i in incidents]}), 200


# --------------------------------------------------------------------------
# Sprint II - Security Data Analytics  (GET /incidents/analytics)  - Zeina Sleiman
#   Data source: incidents and assets tables. Every figure is computed by the
#   database with GROUP BY, so no incident row is loaded into Python.
#   Intended users: Security Administrator, Security Analyst, Auditor.
# --------------------------------------------------------------------------
@incidents_bp.get("/analytics")
@require_roles(ADMIN, ANALYST, AUDITOR, service=SERVICE)
def incident_analytics():
    """Zeina Sleiman - GET /incidents/analytics - aggregated incident statistics"""
    unknown = set(request.args) - {"days", "top"}
    if unknown:
        raise APIError("Unknown analytics parameter(s)", 400,
                       {"unknown": sorted(unknown), "allowed": ["days", "top"]})
    days = _bounded_int(request.args.get("days"), "days", 1, 3650)
    top = _bounded_int(request.args.get("top"), "top", 1, 50) or 5

    filters = []
    if days is not None:
        filters.append(Incident.creation_date >= datetime.now(timezone.utc) - timedelta(days=days))

    def grouped(column, choices):
        rows = dict(db.session.query(column, db.func.count(Incident.incident_id))
                    .filter(*filters).group_by(column).all())
        return {choice: rows.get(choice, 0) for choice in choices}

    by_severity = grouped(Incident.severity, SEVERITY_LEVELS)
    by_status = grouped(Incident.status, INCIDENT_STATUSES)
    by_category = grouped(Incident.category, INCIDENT_CATEGORIES)
    total = sum(by_status.values())
    open_statuses = ("Open", "Under Investigation", "Mitigated")

    trend = (db.session.query(db.func.date(Incident.creation_date), db.func.count(Incident.incident_id))
             .filter(*filters).group_by(db.func.date(Incident.creation_date))
             .order_by(db.func.date(Incident.creation_date)).all())

    affected = (db.session.query(Asset.asset_id, Asset.asset_name, Asset.criticality_level,
                                 db.func.count(Incident.incident_id).label("incidents"))
                .join(Incident, Incident.asset_id == Asset.asset_id).filter(*filters)
                .group_by(Asset.asset_id).order_by(db.desc("incidents"), Asset.asset_id)
                .limit(top).all())

    # Mean time from creation to resolution, in hours (resolved incidents only)
    hours = (db.func.julianday(Incident.resolution_date) - db.func.julianday(Incident.creation_date)) * 24
    resolved_count, mean_hours = (db.session.query(db.func.count(Incident.incident_id), db.func.avg(hours))
                                  .filter(Incident.resolution_date.isnot(None), *filters).one())

    return jsonify({
        "status": "success",
        "window_days": days,
        "total_incidents": total,
        "open_incidents": sum(by_status[s] for s in open_statuses),
        "unassigned_open_incidents": Incident.query.filter(
            Incident.assigned_analyst_id.is_(None), Incident.status.in_(open_statuses), *filters).count(),
        "open_critical_incidents": Incident.query.filter(
            Incident.severity == "Critical", Incident.status.in_(open_statuses), *filters).count(),
        "by_severity": by_severity,
        "by_status": by_status,
        "by_category": by_category,
        "daily_trend": [{"date": day, "incidents": count} for day, count in trend],
        "most_affected_assets": [{"asset_id": a, "asset_name": n, "criticality_level": c, "incidents": k}
                                 for a, n, c, k in affected],
        "resolution": {"resolved_incidents": resolved_count,
                       "mean_hours_to_resolve": round(mean_hours, 2) if mean_hours is not None else None},
    }), 200


def _bounded_int(value, field, low, high):
    if value is None:
        return None
    number = validate_int(value, field)
    if not low <= number <= high:
        raise APIError(f"Parameter '{field}' must be between {low} and {high}", 400)
    return number


# --------------------------------------------------------------------------
# 3. Retrieve Specific Incident  (GET /incidents/<id>)  - Zeina Sleiman
# --------------------------------------------------------------------------
@incidents_bp.get("/<int:incident_id>")
@require_roles(ADMIN, ANALYST, AUDITOR, USER, service=SERVICE)
def get_incident(incident_id):
    """Zeina Sleiman - GET /incidents/<id> - retrieve one incident with notes"""
    incident = _get_incident_or_404(incident_id)

    # Regular users see only incidents they reported; analysts only assigned ones
    denied = ((g.user.role == USER and incident.reporter_id != g.user.user_id) or
              (g.user.role == ANALYST and incident.assigned_analyst_id != g.user.user_id))
    if denied:
        audit("UNAUTHORIZED_ACCESS",
              f"User '{g.user.username}' ({g.user.role}) tried to view incident #{incident_id}",
              SERVICE, "Warning", g.user.user_id)
        raise APIError("User does not have permission to perform this operation", 403)

    return jsonify({"status": "success", "incident": incident.to_dict(include_notes=True)}), 200


# --------------------------------------------------------------------------
# 4. Assign Incident to Analyst  (PUT /incidents/<id>/assign)  - Zeina Sleiman
# --------------------------------------------------------------------------
@incidents_bp.put("/<int:incident_id>/assign")
@require_roles(ADMIN, service=SERVICE)
def assign_incident(incident_id):
    """Zeina Sleiman - PUT /incidents/<id>/assign - assign an incident to an analyst"""
    incident = _get_incident_or_404(incident_id)
    data = get_json_body()
    f = require_fields(data, ["analyst_id"])
    analyst_id = validate_int(f["analyst_id"], "analyst_id")

    analyst = db.session.get(User, analyst_id)
    if analyst is None:
        raise APIError("Analyst user not found", 404, {"analyst_id": analyst_id})
    if analyst.role != ANALYST:
        raise APIError("Assigned user must have the Security Analyst role", 400,
                       {"user": analyst.username, "role": analyst.role})
    if analyst.account_status != "Active":
        raise APIError(f"Analyst account is {analyst.account_status}", 400)
    if incident.status == "Closed":
        raise APIError("Cannot assign a closed incident", 400)

    incident.assigned_analyst_id = analyst.user_id

    # Notification for the analyst (Service 8 table)
    db.session.add(Notification(
        user_id=analyst.user_id,
        title=f"Incident #{incident.incident_id} assigned to you",
        message=f"You have been assigned incident '{incident.title}' "
                f"(severity: {incident.severity}).",
        notification_type="Incident Assignment",
        severity_level=incident.severity,
    ))
    audit("INCIDENT_ASSIGNED",
          f"Incident #{incident_id} assigned to analyst '{analyst.username}' by '{g.user.username}'",
          SERVICE, "Information", g.user.user_id, commit=False)
    db.session.commit()
    return jsonify({"status": "success",
                    "message": f"Incident assigned to {analyst.username}",
                    "incident": incident.to_dict()}), 200


# --------------------------------------------------------------------------
# 5. Update Incident Status  (PUT /incidents/<id>/status)  - Zeina Sleiman
#    Enforces: Open -> Under Investigation -> Mitigated -> Resolved -> Closed
# --------------------------------------------------------------------------
@incidents_bp.put("/<int:incident_id>/status")
@require_roles(ADMIN, ANALYST, service=SERVICE)
def update_incident_status(incident_id):
    """Zeina Sleiman - PUT /incidents/<id>/status - advance the incident lifecycle"""
    incident = _get_incident_or_404(incident_id)

    if g.user.role == ANALYST and incident.assigned_analyst_id != g.user.user_id:
        audit("UNAUTHORIZED_ACCESS",
              f"Analyst '{g.user.username}' tried to update incident #{incident_id} "
              "which is not assigned to them", SERVICE, "Warning", g.user.user_id)
        raise APIError("You can only update incidents assigned to you", 403)

    data = get_json_body()
    f = require_fields(data, ["status"])
    new_status = validate_choice(f["status"], "status", INCIDENT_STATUSES)

    expected = STATUS_TRANSITIONS[incident.status]
    if expected is None:
        raise APIError("Incident is already Closed and cannot change status", 400)
    if new_status != expected:
        raise APIError("Invalid status transition", 400,
                       {"current_status": incident.status,
                        "requested_status": new_status,
                        "allowed_next_status": expected,
                        "lifecycle": " -> ".join(INCIDENT_STATUSES)})

    previous = incident.status
    incident.status = new_status
    if new_status == "Resolved":
        incident.resolution_date = datetime.now(timezone.utc)

    audit("INCIDENT_STATUS_UPDATED",
          f"Incident #{incident_id} moved from '{previous}' to '{new_status}' by '{g.user.username}'",
          SERVICE, "Information", g.user.user_id, commit=False)
    db.session.commit()
    return jsonify({"status": "success",
                    "message": f"Incident status updated from '{previous}' to '{new_status}'",
                    "incident": incident.to_dict()}), 200


# --------------------------------------------------------------------------
# 6. Add Investigation Notes  (POST /incidents/<id>/notes)  - Zeina Sleiman
# --------------------------------------------------------------------------
@incidents_bp.post("/<int:incident_id>/notes")
@require_roles(ADMIN, ANALYST, service=SERVICE)
def add_investigation_note(incident_id):
    """Zeina Sleiman - POST /incidents/<id>/notes - add an investigation note"""
    incident = _get_incident_or_404(incident_id)

    if g.user.role == ANALYST and incident.assigned_analyst_id != g.user.user_id:
        audit("UNAUTHORIZED_ACCESS",
              f"Analyst '{g.user.username}' tried to add a note to incident #{incident_id} "
              "which is not assigned to them", SERVICE, "Warning", g.user.user_id)
        raise APIError("You can only add notes to incidents assigned to you", 403)

    data = get_json_body()
    f = require_fields(data, ["note_content"])
    note = InvestigationNote(
        incident_id=incident.incident_id,
        analyst_id=g.user.user_id,
        note_content=clean_string(f["note_content"], "note_content", 5000),
    )
    db.session.add(note)
    db.session.flush()
    audit("INVESTIGATION_NOTE_ADDED",
          f"Note #{note.note_id} added to incident #{incident_id} by '{g.user.username}'",
          SERVICE, "Information", g.user.user_id, commit=False)
    db.session.commit()
    return jsonify({"status": "success", "message": "Investigation note added",
                    "note": note.to_dict(),
                    "incident": incident.to_dict(include_notes=True)}), 201
