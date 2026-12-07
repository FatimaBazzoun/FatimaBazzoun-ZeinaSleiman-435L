"""
Authentication, role-based authorization and audit helpers shared by all services.
Author: Zeina Sleiman

Authentication mechanism
------------------------
1. POST /users/login verifies the bcrypt password hash and returns a signed
   JWT (JSON Web Token) containing user_id, username and role.
2. Every protected endpoint expects the header:
       Authorization: Bearer <token>
3. @require_roles(...) decodes the token, re-loads the user from the database
   (so deleted / suspended users are rejected even with a valid token),
   checks the role against the allowed list, and records any violation in
   the audit logs table before rejecting the request with 403.
"""
from datetime import datetime, timedelta, timezone
from functools import wraps

import jwt
from flask import current_app, g, request

from app.errors import APIError
from app.extensions import db
from app.models import AuditLog, User

# Role names used throughout the system
ADMIN = "Security Administrator"
ANALYST = "Security Analyst"
USER = "Regular User"
AUDITOR = "Auditor"


# --------------------------------------------------------------------------
# Audit logging helper (writes to the shared Logs table)
# --------------------------------------------------------------------------
def audit(action, description, service, severity="Information", user_id=None, commit=True):
    """Record a security event. Called automatically by the services."""
    entry = AuditLog(
        user_id=user_id,
        action_performed=action,
        description=description,
        severity_level=severity,
        related_service=service,
    )
    db.session.add(entry)
    if commit:
        db.session.commit()
    return entry


# --------------------------------------------------------------------------
# JWT helpers
# --------------------------------------------------------------------------
def generate_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.user_id),
        "username": user.username,
        "role": user.role,
        "iat": now,
        "exp": now + timedelta(hours=current_app.config["JWT_EXPIRY_HOURS"]),
    }
    return jwt.encode(payload, current_app.config["SECRET_KEY"], algorithm="HS256")


def _extract_token() -> str:
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        raise APIError("Missing authentication token. Send 'Authorization: Bearer <token>'", 401)
    return header[len("Bearer "):].strip()


def _decode_token(token: str) -> dict:
    """Verify the signature with the current key, then with the previous key.

    Sprint II key rotation: new tokens are always signed with SIRMS_SECRET_KEY.
    During a rotation the old key is moved to SIRMS_SECRET_KEY_PREVIOUS, so
    tokens issued before the change stay valid until that variable is removed.
    """
    keys = [current_app.config["SECRET_KEY"]]
    if current_app.config.get("SECRET_KEY_PREVIOUS"):
        keys.append(current_app.config["SECRET_KEY_PREVIOUS"])
    for key in keys:
        try:
            return jwt.decode(token, key, algorithms=["HS256"])
        except jwt.ExpiredSignatureError:
            raise APIError("Authentication token has expired. Please log in again.", 401)
        except jwt.InvalidSignatureError:
            continue
        except jwt.InvalidTokenError:
            break
    raise APIError("Invalid authentication token.", 401)


def current_user() -> User:
    """Decode the JWT and load the matching user. Raises 401 on any failure."""
    token = _extract_token()
    payload = _decode_token(token)

    user = db.session.get(User, int(payload["sub"]))
    if user is None:
        raise APIError("User for this token no longer exists.", 401)
    if user.account_status != "Active":
        raise APIError(f"Account is {user.account_status}. Access denied.", 403)
    return user


# --------------------------------------------------------------------------
# Role-based access control decorator
# --------------------------------------------------------------------------
def require_roles(*allowed_roles, service="System"):
    """
    Usage:
        @require_roles(ADMIN, AUDITOR, service="Asset Management")
        def my_endpoint(): ...

    The authenticated user is stored in flask.g.user for the view to use.
    """
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            user = current_user()
            if user.role not in allowed_roles:
                # Mandatory logging of unauthorized access attempts
                audit(
                    action="UNAUTHORIZED_ACCESS",
                    description=(f"User '{user.username}' (role: {user.role}) attempted "
                                 f"{request.method} {request.path} which requires one of: "
                                 f"{', '.join(allowed_roles)}"),
                    service=service,
                    severity="Warning",
                    user_id=user.user_id,
                )
                raise APIError("User does not have permission to perform this operation", 403)
            g.user = user
            return view(*args, **kwargs)
        return wrapper
    return decorator
