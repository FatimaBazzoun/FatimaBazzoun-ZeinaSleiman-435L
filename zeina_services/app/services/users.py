"""
Service 1: Users and Identity Management Service
Student: Zeina Sleiman

Routes
------
POST   /users/register      - Zeina Sleiman - register a new account
POST   /users/login         - Zeina Sleiman - authenticate and receive a JWT
GET    /users               - Zeina Sleiman - list all users (Admin, Auditor)
GET    /users/<username>    - Zeina Sleiman - get one user (Admin, Auditor, or own account)
PUT    /users/<id>          - Zeina Sleiman - update name/email/department (Admin or own account)
DELETE /users/<id>          - Zeina Sleiman - delete a user (Admin only)
"""
from datetime import datetime, timezone

from flask import Blueprint, g, jsonify, request
from sqlalchemy import or_

from app.auth import ADMIN, ANALYST, AUDITOR, USER, audit, current_user, generate_token, require_roles
from app.errors import APIError
from app.extensions import db
from app.models import ACCOUNT_STATUSES, ROLES, User
from app.validators import (clean_string, get_json_body, require_fields, validate_choice,
                            validate_email, validate_password, validate_username)

SERVICE = "Users and Identity Management"
users_bp = Blueprint("users", __name__, url_prefix="/users")


# --------------------------------------------------------------------------
# 1. User Registration  (POST /users/register)  - Zeina Sleiman
# --------------------------------------------------------------------------
@users_bp.post("/register")
def register_user():
    """Zeina Sleiman - POST /users/register - register a new account
    
    Public endpoint. Anyone may register, but only a logged-in Security
    Administrator may create privileged accounts (Analyst / Auditor / Admin).
    Unauthenticated registration always creates a 'Regular User'.
    """
    data = get_json_body()
    fields = require_fields(data, ["full_name", "username", "email", "password",
                                   "department", "role"])

    full_name = clean_string(fields["full_name"], "full_name", 120)
    username = validate_username(fields["username"])
    email = validate_email(fields["email"])
    password = validate_password(fields["password"])
    department = clean_string(fields["department"], "department", 80)
    role = validate_choice(fields["role"], "role", ROLES)

    # Privileged roles require an authenticated administrator
    if role != USER:
        if not request.headers.get("Authorization"):
            raise APIError("Only a Security Administrator can create accounts with role "
                           f"'{role}'. Register as 'Regular User' or log in as an admin.", 403)
        creator = current_user()
        if creator.role != ADMIN:
            audit("UNAUTHORIZED_ACCESS",
                  f"User '{creator.username}' ({creator.role}) tried to create a '{role}' account",
                  SERVICE, "Warning", creator.user_id)
            raise APIError("User does not have permission to perform this operation", 403)

    # Username / email uniqueness (case-insensitive)
    if User.query.filter(db.func.lower(User.username) == username.lower()).first():
        raise APIError("Username already exists", 409, {"username": username})
    if User.query.filter(db.func.lower(User.email) == email).first():
        raise APIError("Email already registered", 409, {"email": email})

    user = User(full_name=full_name, username=username, email=email,
                department=department, role=role, account_status="Active")
    user.set_password(password)
    db.session.add(user)
    db.session.flush()  # get user_id before logging

    audit("USER_CREATED", f"Account '{username}' created with role '{role}'",
          SERVICE, "Information", user.user_id, commit=False)
    db.session.commit()

    return jsonify({"status": "success",
                    "message": "User registered successfully",
                    "user": user.to_dict()}), 201


# --------------------------------------------------------------------------
# 2. User Login  (POST /users/login)  - Zeina Sleiman
# --------------------------------------------------------------------------
@users_bp.post("/login")
def login():
    """Zeina Sleiman - POST /users/login - authenticate and return a JWT"""
    data = get_json_body()
    identifier = (data.get("username") or data.get("email") or "").strip()
    password = data.get("password") or ""
    if not identifier or not password:
        raise APIError("username (or email) and password are required", 400)

    user = User.query.filter(
        or_(db.func.lower(User.username) == identifier.lower(),
            db.func.lower(User.email) == identifier.lower())
    ).first()

    # Same message for unknown user and wrong password (do not leak which one)
    if user is None or not user.check_password(password):
        audit("LOGIN_FAILED", f"Failed login attempt for identifier '{identifier}'",
              SERVICE, "Warning", user.user_id if user else None)
        raise APIError("Invalid username or password", 401)

    if user.account_status != "Active":
        audit("LOGIN_BLOCKED",
              f"Login blocked for '{user.username}': account is {user.account_status}",
              SERVICE, "Warning", user.user_id)
        raise APIError(f"Account is {user.account_status}. Contact an administrator.", 403)

    user.last_login_date = datetime.now(timezone.utc)
    audit("LOGIN_SUCCESS", f"User '{user.username}' logged in", SERVICE,
          "Information", user.user_id, commit=False)
    db.session.commit()

    return jsonify({"status": "success",
                    "message": "Authentication successful",
                    "token": generate_token(user),
                    "token_type": "Bearer",
                    "user": user.to_dict()}), 200


# --------------------------------------------------------------------------
# 5. Retrieve All Users  (GET /users)  - Zeina Sleiman
# --------------------------------------------------------------------------
@users_bp.get("")
@require_roles(ADMIN, AUDITOR, service=SERVICE)
def get_all_users():
    """Zeina Sleiman - GET /users - list all users"""
    users = User.query.order_by(User.user_id).all()
    return jsonify({"status": "success",
                    "count": len(users),
                    "users": [u.to_dict() for u in users]}), 200


# --------------------------------------------------------------------------
# 6. Retrieve User By Username  (GET /users/<username>)  - Zeina Sleiman
# --------------------------------------------------------------------------
@users_bp.get("/<string:username>")
@require_roles(ADMIN, AUDITOR, USER, service=SERVICE)
def get_user_by_username(username):
    """Zeina Sleiman - GET /users/<username> - retrieve one user"""
    user = User.query.filter(db.func.lower(User.username) == username.lower()).first()
    if user is None:
        raise APIError("User not found", 404, {"username": username})

    # Regular users may only look at their own account
    if g.user.role == USER and g.user.user_id != user.user_id:
        audit("UNAUTHORIZED_ACCESS",
              f"User '{g.user.username}' tried to view account '{username}'",
              SERVICE, "Warning", g.user.user_id)
        raise APIError("User does not have permission to perform this operation", 403)

    return jsonify({"status": "success", "user": user.to_dict()}), 200


# --------------------------------------------------------------------------
# 3. Update User Information  (PUT /users/<id>)  - Zeina Sleiman
# --------------------------------------------------------------------------
@users_bp.put("/<int:user_id>")
@require_roles(ADMIN, USER, service=SERVICE)
def update_user(user_id):
    """Zeina Sleiman - PUT /users/<id> - update user information"""
    user = db.session.get(User, user_id)
    if user is None:
        raise APIError("User not found", 404, {"user_id": user_id})

    if g.user.role == USER and g.user.user_id != user_id:
        audit("UNAUTHORIZED_ACCESS",
              f"User '{g.user.username}' tried to update user id {user_id}",
              SERVICE, "Warning", g.user.user_id)
        raise APIError("User does not have permission to perform this operation", 403)

    data = get_json_body()
    changes = []

    if "full_name" in data:
        user.full_name = clean_string(data["full_name"], "full_name", 120)
        if not user.full_name:
            raise APIError("full_name cannot be empty", 400)
        changes.append("full_name")
    if "email" in data:
        new_email = validate_email(data["email"])
        clash = User.query.filter(db.func.lower(User.email) == new_email,
                                  User.user_id != user_id).first()
        if clash:
            raise APIError("Email already registered", 409)
        user.email = new_email
        changes.append("email")
    if "department" in data:
        user.department = clean_string(data["department"], "department", 80)
        if not user.department:
            raise APIError("department cannot be empty", 400)
        changes.append("department")

    # Only administrators may change role or account status
    if "role" in data or "account_status" in data:
        if g.user.role != ADMIN:
            audit("UNAUTHORIZED_ACCESS",
                  f"User '{g.user.username}' tried to change role/status of user id {user_id}",
                  SERVICE, "Warning", g.user.user_id)
            raise APIError("Only a Security Administrator can change role or account status", 403)
        if "role" in data:
            new_role = validate_choice(data["role"], "role", ROLES)
            if new_role != user.role:
                audit("ROLE_CHANGED",
                      f"Role of '{user.username}' changed from '{user.role}' to '{new_role}'",
                      SERVICE, "Critical", g.user.user_id, commit=False)
                user.role = new_role
                changes.append("role")
        if "account_status" in data:
            new_status = validate_choice(data["account_status"],
                                         "account_status", ACCOUNT_STATUSES)
            if new_status != user.account_status:
                audit("ACCOUNT_STATUS_CHANGED",
                      f"Account status of '{user.username}' changed from "
                      f"'{user.account_status}' to '{new_status}'",
                      SERVICE, "Warning", g.user.user_id, commit=False)
                user.account_status = new_status
                changes.append("account_status")

    if not changes:
        raise APIError("No updatable fields provided", 400,
                       {"updatable_fields": ["full_name", "email", "department",
                                             "role (admin)", "account_status (admin)"]})

    audit("USER_UPDATED", f"User '{user.username}' updated fields: {', '.join(changes)}",
          SERVICE, "Information", g.user.user_id, commit=False)
    db.session.commit()
    return jsonify({"status": "success", "message": "User updated successfully",
                    "updated_fields": changes, "user": user.to_dict()}), 200


# --------------------------------------------------------------------------
# 4. Delete User  (DELETE /users/<id>)  - Zeina Sleiman
# --------------------------------------------------------------------------
@users_bp.delete("/<int:user_id>")
@require_roles(ADMIN, service=SERVICE)
def delete_user(user_id):
    """Zeina Sleiman - DELETE /users/<id> - delete a user"""
    user = db.session.get(User, user_id)
    if user is None:
        raise APIError("User not found", 404, {"user_id": user_id})
    if user.user_id == g.user.user_id:
        raise APIError("An administrator cannot delete their own account", 400)
    if user.owned_assets or user.reported_incidents or user.assigned_incidents:
        raise APIError("User is referenced by assets or incidents and cannot be deleted. "
                       "Set account_status to 'Inactive' instead.", 409)

    username = user.username
    # Keep audit history: detach logs/notes from the user instead of deleting them
    for log in user.logs:
        log.user_id = None
    db.session.delete(user)
    audit("USER_DELETED", f"Account '{username}' (id {user_id}) deleted by '{g.user.username}'",
          SERVICE, "Critical", g.user.user_id, commit=False)
    db.session.commit()
    return jsonify({"status": "success",
                    "message": f"User '{username}' deleted successfully"}), 200
