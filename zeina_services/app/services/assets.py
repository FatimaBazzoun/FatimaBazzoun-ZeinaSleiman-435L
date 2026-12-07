"""
Service 2: Asset Management Service
Student: Zeina Sleiman

Routes
------
POST   /assets            - Zeina Sleiman - add a new asset (Admin)
GET    /assets            - Zeina Sleiman - list all assets (Admin, Auditor)
GET    /assets/search     - Zeina Sleiman - search assets (Admin, Analyst, Auditor)
GET    /assets/<id>       - Zeina Sleiman - get one asset (Admin, Analyst, Auditor)
PUT    /assets/<id>       - Zeina Sleiman - update an asset (Admin)
DELETE /assets/<id>       - Zeina Sleiman - delete an asset (Admin)
"""
from flask import Blueprint, g, jsonify, request
from sqlalchemy.orm import joinedload

from app.auth import ADMIN, ANALYST, AUDITOR, audit, require_roles
from app.errors import APIError
from app.extensions import db
from app.models import ASSET_STATUSES, ASSET_TYPES, CRITICALITY_LEVELS, Asset, User
from app.validators import (clean_string, get_json_body, require_fields, validate_choice,
                            validate_int, validate_ip)

SERVICE = "Asset Management"
assets_bp = Blueprint("assets", __name__, url_prefix="/assets")


def _like_escape(value: str) -> str:
    """Escape LIKE wildcards so user input is matched literally."""
    return (value.strip().replace("\\", "\\\\")
            .replace("%", "\\%").replace("_", "\\_"))


def _resolve_owner(value):
    """Owner may be given as a user_id (int) or a username (str)."""
    if isinstance(value, int) and not isinstance(value, bool):
        owner = db.session.get(User, value)
    else:
        owner = User.query.filter(db.func.lower(User.username) == str(value).strip().lower()).first()
    if owner is None:
        raise APIError("Owner not found", 404, {"owner": value})
    return owner


# --------------------------------------------------------------------------
# 1. Add New Asset  (POST /assets)  - Zeina Sleiman
# --------------------------------------------------------------------------
@assets_bp.post("")
@require_roles(ADMIN, service=SERVICE)
def create_asset():
    """Zeina Sleiman - POST /assets - add a new asset"""
    data = get_json_body()
    f = require_fields(data, ["asset_name", "asset_type", "ip_address",
                              "department", "owner", "criticality_level"])

    asset = Asset(
        asset_name=clean_string(f["asset_name"], "asset_name", 120),
        asset_type=validate_choice(f["asset_type"], "asset_type", ASSET_TYPES),
        ip_address=validate_ip(f["ip_address"]),
        department=clean_string(f["department"], "department", 80),
        owner_id=_resolve_owner(f["owner"]).user_id,
        criticality_level=validate_choice(f["criticality_level"], "criticality_level",
                                          CRITICALITY_LEVELS),
        operating_system=clean_string(data.get("operating_system"), "operating_system", 80),
        location=clean_string(data.get("location"), "location", 120),
        status=validate_choice(data.get("status", "Active"), "status", ASSET_STATUSES),
    )
    db.session.add(asset)
    db.session.flush()
    audit("ASSET_CREATED", f"Asset '{asset.asset_name}' (id {asset.asset_id}, "
          f"criticality {asset.criticality_level}) created by '{g.user.username}'",
          SERVICE, "Information", g.user.user_id, commit=False)
    db.session.commit()
    return jsonify({"status": "success", "message": "Asset created successfully",
                    "asset": asset.to_dict()}), 201


# --------------------------------------------------------------------------
# 4. Retrieve All Assets  (GET /assets)  - Zeina Sleiman
# --------------------------------------------------------------------------
@assets_bp.get("")
@require_roles(ADMIN, AUDITOR, service=SERVICE)
def get_all_assets():
    """Zeina Sleiman - GET /assets - list all assets"""
    # Sprint II optimization 2: load each owner in the same SELECT (JOIN) so
    # to_dict() does not send one more query for each different owner.
    assets = Asset.query.options(joinedload(Asset.owner)).order_by(Asset.asset_id).all()
    return jsonify({"status": "success", "count": len(assets),
                    "assets": [a.to_dict() for a in assets]}), 200


# --------------------------------------------------------------------------
# 6. Search Assets  (GET /assets/search)  - Zeina Sleiman
#    Must be declared BEFORE /<int:asset_id> so 'search' is not treated as an id.
# --------------------------------------------------------------------------
@assets_bp.get("/search")
@require_roles(ADMIN, ANALYST, AUDITOR, service=SERVICE)
def search_assets():
    """Zeina Sleiman - GET /assets/search - search assets by criteria"""
    allowed = {"asset_name", "asset_type", "ip_address", "department", "criticality_level", "status"}
    unknown = set(request.args) - allowed
    if unknown:
        raise APIError("Unknown search parameter(s)", 400,
                       {"unknown": sorted(unknown), "allowed": sorted(allowed)})
    if not request.args:
        raise APIError("Provide at least one search parameter", 400, {"allowed": sorted(allowed)})

    q = Asset.query
    if v := request.args.get("asset_name"):
        q = q.filter(Asset.asset_name.ilike(f"%{_like_escape(v)}%", escape="\\"))
    if v := request.args.get("asset_type"):
        q = q.filter(Asset.asset_type == validate_choice(v, "asset_type", ASSET_TYPES))
    if v := request.args.get("ip_address"):
        q = q.filter(Asset.ip_address.like(f"{_like_escape(v)}%", escape="\\"))
    if v := request.args.get("department"):
        q = q.filter(Asset.department.ilike(f"%{_like_escape(v)}%", escape="\\"))
    if v := request.args.get("criticality_level"):
        q = q.filter(Asset.criticality_level ==
                     validate_choice(v, "criticality_level", CRITICALITY_LEVELS))
    if v := request.args.get("status"):
        q = q.filter(Asset.status == validate_choice(v, "status", ASSET_STATUSES))

    results = q.options(joinedload(Asset.owner)).order_by(Asset.asset_id).all()
    return jsonify({"status": "success", "criteria": dict(request.args),
                    "count": len(results), "assets": [a.to_dict() for a in results]}), 200


# --------------------------------------------------------------------------
# 5. Retrieve Specific Asset  (GET /assets/<id>)  - Zeina Sleiman
# --------------------------------------------------------------------------
@assets_bp.get("/<int:asset_id>")
@require_roles(ADMIN, ANALYST, AUDITOR, service=SERVICE)
def get_asset(asset_id):
    """Zeina Sleiman - GET /assets/<id> - retrieve one asset"""
    asset = db.session.get(Asset, asset_id)
    if asset is None:
        raise APIError("Asset not found", 404, {"asset_id": asset_id})
    return jsonify({"status": "success", "asset": asset.to_dict(include_relations=True)}), 200


# --------------------------------------------------------------------------
# 2. Update Asset Information  (PUT /assets/<id>)  - Zeina Sleiman
# --------------------------------------------------------------------------
@assets_bp.put("/<int:asset_id>")
@require_roles(ADMIN, service=SERVICE)
def update_asset(asset_id):
    """Zeina Sleiman - PUT /assets/<id> - update an asset"""
    asset = db.session.get(Asset, asset_id)
    if asset is None:
        raise APIError("Asset not found", 404, {"asset_id": asset_id})

    data = get_json_body()
    before = asset.to_dict()
    changes = []

    if "asset_name" in data:
        asset.asset_name = clean_string(data["asset_name"], "asset_name", 120)
        if not asset.asset_name:
            raise APIError("asset_name cannot be empty", 400)
        changes.append("asset_name")
    if "asset_type" in data:
        asset.asset_type = validate_choice(data["asset_type"], "asset_type", ASSET_TYPES)
        changes.append("asset_type")
    if "ip_address" in data:
        asset.ip_address = validate_ip(data["ip_address"])
        changes.append("ip_address")
    if "owner" in data:
        asset.owner_id = _resolve_owner(data["owner"]).user_id
        changes.append("owner")
    if "department" in data:
        asset.department = clean_string(data["department"], "department", 80)
        changes.append("department")
    if "criticality_level" in data:
        asset.criticality_level = validate_choice(data["criticality_level"],
                                                  "criticality_level", CRITICALITY_LEVELS)
        changes.append("criticality_level")
    if "status" in data:
        asset.status = validate_choice(data["status"], "status", ASSET_STATUSES)
        changes.append("status")
    if "operating_system" in data:
        asset.operating_system = clean_string(data["operating_system"], "operating_system", 80)
        changes.append("operating_system")
    if "location" in data:
        asset.location = clean_string(data["location"], "location", 120)
        changes.append("location")

    if not changes:
        raise APIError("No updatable fields provided", 400)

    audit("ASSET_UPDATED", f"Asset id {asset_id} updated fields: {', '.join(changes)}",
          SERVICE, "Information", g.user.user_id, commit=False)
    db.session.commit()
    return jsonify({"status": "success", "message": "Asset updated successfully",
                    "updated_fields": changes, "before": before, "after": asset.to_dict()}), 200


# --------------------------------------------------------------------------
# 3. Delete Asset  (DELETE /assets/<id>)  - Zeina Sleiman
# --------------------------------------------------------------------------
@assets_bp.delete("/<int:asset_id>")
@require_roles(ADMIN, service=SERVICE)
def delete_asset(asset_id):
    """Zeina Sleiman - DELETE /assets/<id> - delete an asset"""
    asset = db.session.get(Asset, asset_id)
    if asset is None:
        raise APIError("Asset not found", 404, {"asset_id": asset_id})
    if asset.incidents:
        raise APIError("Asset is linked to incidents and cannot be deleted. "
                       "Set status to 'Inactive' instead.", 409,
                       {"related_incident_ids": [i.incident_id for i in asset.incidents]})

    name = asset.asset_name
    db.session.delete(asset)
    audit("ASSET_DELETED", f"Asset '{name}' (id {asset_id}) deleted by '{g.user.username}'",
          SERVICE, "Warning", g.user.user_id, commit=False)
    db.session.commit()
    return jsonify({"status": "success", "message": f"Asset '{name}' deleted successfully"}), 200
