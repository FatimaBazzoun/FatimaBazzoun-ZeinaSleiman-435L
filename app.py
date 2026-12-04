
from flask import Flask, current_app, request, jsonify, g
from flask_sqlalchemy import SQLAlchemy
from functools import wraps
from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    get_jwt_identity,
    jwt_required,
)
import ipaddress
import hashlib
import hmac
import json
import os
import math
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash, check_password_hash
import re
from sqlalchemy import DDL, event, func, or_
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from datetime import datetime, timedelta, timezone
from security_reports import ReportAPIClient, ReportSourceError, SecurityReportsService, configured_sources

@event.listens_for(Engine, "connect")
def enable_sqlite_foreign_keys(dbapi_connection, _connection_record):
    """Enable SQLite foreign-key checks for every application connection."""

    if dbapi_connection.__class__.__module__.startswith("sqlite3"):
        dbapi_connection.execute("PRAGMA foreign_keys = ON")


load_dotenv()
app = Flask(__name__)

# Database configuration
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
    "SQLALCHEMY_DATABASE_URI", "sqlite:///security.db"
)
db = SQLAlchemy(app)



app.config["JWT_SECRET_KEY"] = os.environ["JWT_SECRET_KEY"]

# Token expires after 8 hours
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=8)
app.config["REPORT_SERVICE_URLS"] = configured_sources(os.environ)

jwt = JWTManager(app)


@jwt.unauthorized_loader
def missing_jwt_token(_reason):
    """Return a consistent 401 response when a protected API has no JWT."""

    return jsonify({"error": "Authentication required"}), 401


@jwt.invalid_token_loader
def invalid_jwt_token(_reason):
    """Return a consistent 401 response for malformed or invalid JWTs."""

    return jsonify({"error": "Invalid authentication token"}), 401


@jwt.expired_token_loader
def expired_jwt_token(_jwt_header, _jwt_payload):
    """Return a consistent 401 response for expired JWTs."""

    return jsonify({"error": "Authentication token has expired"}), 401

class Department(db.Model):
    """Asset departments; user profile departments remain backward compatible."""

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    name_key = db.Column(db.String(200), unique=True, nullable=False)
    assets = db.relationship("Asset", back_populates="department_record", passive_deletes="all")


# Asset database table
class Asset(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    asset_type = db.Column(db.String(50), nullable=False)
    ip_address = db.Column(db.String(45), nullable=False)
    operating_system = db.Column(db.String(100), nullable=True)
    department = db.Column(db.String(100), nullable=False)
    department_id = db.Column(db.Integer, db.ForeignKey("department.id", ondelete="RESTRICT"),
                              nullable=True, index=True)
    department_record = db.relationship("Department", back_populates="assets")
    owner = db.Column(db.String(100), nullable=False)
    # This column already exists in the preserved SQLite database. Mapping it
    # here lets User deletion protect owned assets without changing asset APIs.
    owner_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id", ondelete="RESTRICT"),
        nullable=True,
    )
    location = db.Column(db.String(100), nullable=True)
    criticality = db.Column(db.String(20), nullable=False)
    status = db.Column(db.String(30), default="Active")
    owner_user = db.relationship(
        "User", foreign_keys=[owner_id], back_populates="owned_assets"
    )
    incidents = db.relationship("Incident", back_populates="asset", passive_deletes="all")
    vulnerabilities = db.relationship("Vulnerability", back_populates="asset", passive_deletes="all")


# User database table
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(100), nullable=False) #required
    username = db.Column(db.String(80), unique=True, nullable=False)#required
    email = db.Column(db.String(120), unique=True, nullable=False)#required
    password_hash = db.Column(db.String(255), nullable=False)#required
    department = db.Column(db.String(100), nullable=False)#required
    role = db.Column(db.String(50), nullable=False)#required
    account_status = db.Column(db.String(20), default="Active")
    # Existing records may have unknown dates. Never fabricate a historical date.
    created_at = db.Column(db.DateTime, nullable=True,
                           default=lambda: datetime.now(timezone.utc))
    last_login_at = db.Column(db.DateTime, nullable=True)
    __table_args__ = (
        db.Index("ux_user_username_ci", func.lower(username), unique=True),
        db.Index("ux_user_email_ci", func.lower(email), unique=True),
    )
    owned_assets = db.relationship(
        "Asset",
        foreign_keys=lambda: [Asset.owner_id],
        back_populates="owner_user",
        passive_deletes=True,
    )
    reported_incidents = db.relationship(
        "Incident", foreign_keys="Incident.reporter_id", back_populates="reporter",
        passive_deletes="all",
    )
    assigned_incidents = db.relationship(
        "Incident", foreign_keys="Incident.assigned_analyst_id", back_populates="assigned_analyst",
        passive_deletes="all",
    )
    investigation_notes = db.relationship(
        "InvestigationNote", back_populates="author", passive_deletes="all",
    )
    audit_logs = db.relationship("AuditLog", back_populates="user", passive_deletes="all")
    notifications = db.relationship("Notification", back_populates="user", passive_deletes="all")
    created_playbooks = db.relationship("Playbook", back_populates="creator", passive_deletes="all")
    response_actions = db.relationship("ResponseAction", back_populates="assigned_user", passive_deletes="all")
    action_history = db.relationship("ActionExecutionHistory", back_populates="actor", passive_deletes="all")


class AssetHistory(db.Model):
    """Immutable Asset Management history retained after an asset is deleted."""

    __tablename__ = "asset_history"

    id = db.Column(db.Integer, primary_key=True)
    # No foreign key is intentional: history must remain available after an
    # asset is deleted, and deletion must never cascade into its evidence.
    asset_id = db.Column(db.Integer, nullable=False)
    action = db.Column(db.String(20), nullable=False)
    timestamp = db.Column(
        db.DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    user_id = db.Column(db.Integer, nullable=False)
    changes = db.Column(db.Text, nullable=False)

    __table_args__ = (
        db.Index("ix_asset_history_asset_id_timestamp", "asset_id", "timestamp"),
    )


class Incident(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    category = db.Column(db.String(100), nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    reporter_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="RESTRICT"), nullable=False, index=True)
    asset_id = db.Column(db.Integer, db.ForeignKey("asset.id", ondelete="RESTRICT"), nullable=False, index=True)
    assigned_analyst_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="RESTRICT"), nullable=True, index=True)
    status = db.Column(db.String(30), nullable=False, default="Open")
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    resolved_at = db.Column(db.DateTime, nullable=True)
    reporter = db.relationship("User", foreign_keys=[reporter_id], back_populates="reported_incidents")
    assigned_analyst = db.relationship("User", foreign_keys=[assigned_analyst_id], back_populates="assigned_incidents")
    asset = db.relationship("Asset", back_populates="incidents")
    notes = db.relationship("InvestigationNote", back_populates="incident", passive_deletes="all",
                            order_by="(InvestigationNote.created_at, InvestigationNote.id)")
    __table_args__ = (
        db.CheckConstraint("severity IN ('Low','Medium','High','Critical')", name="ck_incident_severity"),
        db.CheckConstraint("status IN ('Open','Under Investigation','Mitigated','Resolved','Closed')", name="ck_incident_status"),
    )


class InvestigationNote(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incident.id", ondelete="RESTRICT"), nullable=False, index=True)
    # The assignment calls this Analyst ID; an authorized administrator can also author a note.
    analyst_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="RESTRICT"), nullable=False, index=True)
    content = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    incident = db.relationship("Incident", back_populates="notes")
    author = db.relationship("User", back_populates="investigation_notes")


class Playbook(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    incident_category = db.Column(db.String(100), nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    created_by = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="RESTRICT"), nullable=False, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    creator = db.relationship("User", back_populates="created_playbooks")
    actions = db.relationship("ResponseAction", back_populates="playbook", passive_deletes="all", order_by="ResponseAction.step_number")
    __table_args__ = (db.CheckConstraint("severity IN ('Low','Medium','High','Critical')", name="ck_playbook_severity"),
                      {"sqlite_autoincrement": True})


class ResponseAction(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    playbook_id = db.Column(db.Integer, db.ForeignKey("playbook.id", ondelete="RESTRICT"), nullable=False, index=True)
    action_description = db.Column(db.Text, nullable=False)
    step_number = db.Column(db.Integer, nullable=False)
    status = db.Column(db.String(20), nullable=False, default="Pending")
    assigned_user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="RESTRICT"), nullable=True, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    completed_at = db.Column(db.DateTime, nullable=True)
    playbook = db.relationship("Playbook", back_populates="actions")
    assigned_user = db.relationship("User", back_populates="response_actions")
    __table_args__ = (
        db.UniqueConstraint("playbook_id", "step_number", name="uq_response_action_step"),
        db.CheckConstraint("step_number > 0", name="ck_response_action_step"),
        db.CheckConstraint("status IN ('Pending','In Progress','Completed')", name="ck_response_action_status"),
        db.CheckConstraint("status = 'Pending' OR assigned_user_id IS NOT NULL", name="ck_response_action_assignee"),
        db.CheckConstraint("(status = 'Completed') = (completed_at IS NOT NULL)", name="ck_response_action_completion"),
        db.CheckConstraint("completed_at IS NULL OR completed_at >= created_at", name="ck_response_action_dates"),
        {"sqlite_autoincrement": True},
    )


class ActionExecutionHistory(db.Model):
    """Immutable snapshots survive deletion of their source Playbook/Action."""
    id = db.Column(db.Integer, primary_key=True)
    action_id = db.Column(db.Integer, nullable=False, index=True)
    playbook_id = db.Column(db.Integer, nullable=False, index=True)
    event = db.Column(db.String(20), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="RESTRICT"), nullable=False, index=True)
    timestamp = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    changes = db.Column(db.Text, nullable=False)
    actor = db.relationship("User", back_populates="action_history")
    __table_args__ = (db.CheckConstraint("event IN ('CREATED','UPDATED','DELETED')", name="ck_action_history_event"),
                      {"sqlite_autoincrement": True})


ACTION_HISTORY_TRIGGERS = tuple(
    f"CREATE TRIGGER action_history_no_{operation.lower()} BEFORE {operation} ON action_execution_history "
    "BEGIN SELECT RAISE(ABORT, 'Action execution history is immutable'); END"
    for operation in ("UPDATE", "DELETE")
)
for history_trigger in ACTION_HISTORY_TRIGGERS:
    event.listen(ActionExecutionHistory.__table__, "after_create", DDL(history_trigger).execute_if(dialect="sqlite"))


class Notification(db.Model):
    """In-app delivery history; never cascade when a recipient is deleted."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="RESTRICT"), nullable=False, index=True)
    title = db.Column(db.String(200), nullable=False)
    message = db.Column(db.Text, nullable=False)
    notification_type = db.Column(db.String(30), nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    status = db.Column(db.String(10), nullable=False, default="Unread")
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    read_at = db.Column(db.DateTime, nullable=True)
    user = db.relationship("User", back_populates="notifications")
    __table_args__ = (
        db.CheckConstraint("notification_type IN ('Incident Assignment','Security Alert','System Notification','Threat Alert','Vulnerability Alert')", name="ck_notification_type"),
        db.CheckConstraint("severity IN ('Low','Medium','High','Critical')", name="ck_notification_severity"),
        db.CheckConstraint("status IN ('Unread','Read')", name="ck_notification_status"),
        db.CheckConstraint("(status = 'Read') = (read_at IS NOT NULL)", name="ck_notification_read"),
        db.CheckConstraint("read_at IS NULL OR read_at >= created_at", name="ck_notification_dates"),
    )


class Vulnerability(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    cve_identifier = db.Column(db.String(28), nullable=False, index=True)
    cvss_score = db.Column(db.Float, nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    asset_id = db.Column(db.Integer, db.ForeignKey("asset.id", ondelete="RESTRICT"), nullable=False, index=True)
    discovery_source = db.Column(db.String(200), nullable=False)
    status = db.Column(db.String(30), nullable=False, default="Open")
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    resolved_at = db.Column(db.DateTime, nullable=True)
    asset = db.relationship("Asset", back_populates="vulnerabilities")
    __table_args__ = (
        db.CheckConstraint("cvss_score >= 0 AND cvss_score <= 10", name="ck_vulnerability_cvss"),
        db.CheckConstraint("severity IN ('Low','Medium','High','Critical')", name="ck_vulnerability_severity"),
        db.CheckConstraint("status IN ('Open','Under Investigation','In Progress','Resolved','Closed')", name="ck_vulnerability_status"),
        db.CheckConstraint("(status IN ('Resolved','Closed')) = (resolved_at IS NOT NULL)", name="ck_vulnerability_resolution"),
        db.CheckConstraint("resolved_at IS NULL OR resolved_at >= created_at", name="ck_vulnerability_dates"),
    )


class Threat(db.Model):
    """One canonical indicator per type/value pair; no invented incident linkage."""

    id = db.Column(db.Integer, primary_key=True)
    threat_type = db.Column(db.String(30), nullable=False)
    threat_value = db.Column(db.String(2048), nullable=False)
    description = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    source = db.Column(db.String(200), nullable=False)
    date_added = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    __table_args__ = (
        db.UniqueConstraint("threat_type", "threat_value", name="uq_threat_indicator"),
        db.CheckConstraint("threat_type IN ('IP Address','Domain','File Hash','Malware Signature','Other Indicators')",
                           name="ck_threat_type"),
        db.CheckConstraint("severity IN ('Low','Medium','High','Critical')", name="ck_threat_severity"),
    )


class AuditLog(db.Model):
    """Append-only security records; anonymous failures have no asserted User identity."""

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="RESTRICT"), nullable=True, index=True)
    action = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc), index=True)
    severity = db.Column(db.String(20), nullable=False)
    related_service = db.Column(db.String(100), nullable=False)
    user = db.relationship("User", back_populates="audit_logs")
    __table_args__ = (
        db.CheckConstraint("severity IN ('Information','Warning','Error','Critical')", name="ck_audit_severity"),
        {"sqlite_autoincrement": True},
    )


AUDIT_IMMUTABILITY_SQL = """CREATE TRIGGER audit_log_immutable BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'Audit logs are immutable'); END"""
event.listen(AuditLog.__table__, "after_create", DDL(AUDIT_IMMUTABILITY_SQL).execute_if(dialect="sqlite"))


class AuditUnavailable(Exception):
    """Do not report a successful mutation whose required audit record could not persist."""


class SecurityAuditService:
    @staticmethod
    def commit(action, description, related_service, *, user_id=None, severity="Information"):
        # A Core INSERT avoids autoflushing pending business changes. Its failure
        # can be identified separately; the later commit flushes business changes
        # in the same transaction and rolls back this append if they fail.
        try:
            with db.session.no_autoflush:
                db.session.execute(AuditLog.__table__.insert().values(
                    user_id=user_id, action=action, description=description,
                    severity=severity, related_service=related_service))
        except SQLAlchemyError as error:
            db.session.rollback()
            raise AuditUnavailable from error
        db.session.commit()


@app.errorhandler(AuditUnavailable)
def audit_unavailable(_error):
    db.session.rollback()
    app.logger.error("Required security audit persistence failed; transaction rolled back")
    return jsonify({"error": "Security audit logging unavailable; operation was not completed"}), 503


def commit_audited(action, description, service):
    SecurityAuditService.commit(action, description, service, user_id=getattr(g, "audit_user_id", None))


@app.after_request
def audit_rejected_access(response):
    services = {"users": "Users and Identity Management", "roles": "Users and Identity Management",
                "assets": "Asset Management", "incidents": "Incident Management",
                "threats": "Threat Intelligence", "logs": "Security Audit Logging", "reports": "Security Reports",
                "vulnerabilities": "Vulnerability Management", "notifications": "Notification Management",
                "playbooks": "Security Playbooks and Response Automation", "actions": "Security Playbooks and Response Automation"}
    relative = request.path.removeprefix("/Fatima-Bazzoun-Zeina").strip("/").split("/")[0]
    service = services.get(relative)
    failed_login = request.endpoint == "login" and 400 <= response.status_code < 500
    if service and (failed_login or response.status_code in (401, 403)):
        # Never log raw bodies, credentials, JWTs, query strings or attacker-controlled identifiers.
        db.session.rollback()
        rule = request.url_rule.rule if request.url_rule else "unmatched route"
        try:
            SecurityAuditService.commit("LOGIN_FAILURE" if failed_login else "UNAUTHORIZED_ACCESS",
                                        f"{request.method} {rule} rejected (HTTP {response.status_code})",
                                        service, user_id=getattr(g, "audit_user_id", None), severity="Warning")
        except (AuditUnavailable, SQLAlchemyError):
            db.session.rollback()
            app.logger.error("Rejected-request audit persistence failed")
            unavailable = jsonify({"error": "Security audit logging unavailable; access remains denied"})
            unavailable.status_code = 503
            return unavailable
    return response


def account_token_binding(user):
    """Bind newly issued JWTs to an account without exporting its hash."""
    material = f"{user.id}:{user.password_hash}".encode("utf-8")
    secret = app.config["JWT_SECRET_KEY"]
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    return hmac.new(secret, material, hashlib.sha256).hexdigest()


@jwt.additional_claims_loader
def bind_user_token(identity):
    try:
        user = db.session.get(User, int(identity))
    except (TypeError, ValueError):
        return {}
    return {"account_binding": account_token_binding(user)} if user is not None else {}


@jwt.token_verification_loader
def verify_account_binding(_header, payload):
    # Previously issued tokens remain compatible until their normal expiration.
    # New tokens cannot authenticate a replacement account if SQLite reuses an ID.
    binding = payload.get("account_binding")
    if binding is None:
        return True
    try:
        user_id = int(payload.get("sub"))
    except (TypeError, ValueError):
        return False
    if not 0 < user_id <= 9223372036854775807:
        return False
    user = db.session.get(User, user_id)
    return (user is not None and isinstance(binding, str)
            and re.fullmatch(r"[0-9a-f]{64}", binding) is not None
            and hmac.compare_digest(binding, account_token_binding(user)))


@jwt.token_verification_failed_loader
def invalid_account_binding(_header, _payload):
    return jsonify({"error": "Invalid authentication token"}), 401

# Check permissions before accessing asset APIs
def require_asset_roles(*allowed_roles):

    def decorator(func):

        @wraps(func)
        @jwt_required()
        def wrapper(*args, **kwargs):

            # Identify the logged-in user
            try:
                user_id = int(get_jwt_identity())
            except (TypeError, ValueError):
                return jsonify({
                    "error": "Invalid user identity"
                }), 401

            if not 0 < user_id <= 9223372036854775807:
                return jsonify({"error": "Invalid user identity"}), 401
            user = db.session.get(User, user_id)
            if user is not None:
                g.audit_user_id = user.id

            # Check account status
            if user is None or user.account_status != "Active":
                return jsonify({
                    "error": "Invalid or inactive account"
                }), 401

            # Check role permissions
            if user.role not in allowed_roles:
                return jsonify({
                    "error": "Forbidden: insufficient permissions"
                }), 403

            return func(*args, **kwargs)

        return wrapper

    return decorator


# Users and Identity Management helpers. Password hashes are deliberately not
# part of the public serializer used by any User API response.
ROLE_SECURITY_ADMINISTRATOR = "Security Administrator"
ROLE_SECURITY_ANALYST = "Security Analyst"
ROLE_REGULAR_EMPLOYEE = "Regular Employee/User"
ROLE_AUDITOR = "Auditor"
USER_ROLES = (
    ROLE_SECURITY_ADMINISTRATOR, ROLE_SECURITY_ANALYST,
    ROLE_REGULAR_EMPLOYEE, ROLE_AUDITOR,
)
# This catalog describes only implemented Service 1 capabilities. Other service
# permissions remain the responsibility of those services and their owners.
USER_PERMISSIONS = {
    ROLE_SECURITY_ADMINISTRATOR: (
        "users.register", "users.read", "users.list", "users.update",
        "users.delete", "roles.read", "roles.assign", "roles.update", "roles.remove",
    ),
    ROLE_SECURITY_ANALYST: (),
    ROLE_REGULAR_EMPLOYEE: (
        "users.register_self", "users.read_own", "users.update_own", "roles.read_own",
    ),
    ROLE_AUDITOR: ("users.read", "users.list", "roles.read"),
}
USER_PROFILE_FIELDS = {"full_name", "email", "department"}
EMAIL_PATTERN = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
MAX_PASSWORD_LENGTH = 1024


def valid_user_email(value):
    """Accept conventional mailbox addresses, including plus-addressing."""
    if not EMAIL_PATTERN.fullmatch(value):
        return False
    local, domain = value.rsplit("@", 1)
    if (len(local) > 64 or local.startswith(".") or local.endswith(".")
            or ".." in local
            or not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+", local)):
        return False
    labels = domain.split(".")
    return (len(labels) >= 2
            and all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                    for label in labels)
            and bool(re.fullmatch(r"[A-Za-z]{2,63}", labels[-1])))


def contains_control_characters(value):
    return any(ord(character) < 32 or ord(character) == 127 for character in value)


def serialize_user_timestamp(value):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def serialize_user(user):
    """Return a safe User representation without credentials or hash data."""

    return {
        "id": user.id,
        "full_name": user.full_name,
        "username": user.username,
        "email": user.email,
        "department": user.department,
        "role": user.role,
        "account_status": user.account_status,
        "created_at": serialize_user_timestamp(user.created_at),
        "last_login_at": serialize_user_timestamp(user.last_login_at),
    }


def get_active_jwt_user():
    """Resolve the current active account from an already-verified JWT."""

    try:
        user_id = int(get_jwt_identity())
    except (TypeError, ValueError):
        return None, "Invalid user identity"

    if not 0 < user_id <= 9223372036854775807:
        return None, "Invalid user identity"
    user = db.session.get(User, user_id)
    if user is not None:
        g.audit_user_id = user.id
    if user is None or user.account_status != "Active":
        return None, "Invalid or inactive account"
    return user, None


def require_user_roles(*allowed_roles):
    """Require an active account whose role is allowed for a User API."""

    def decorator(view_function):
        @wraps(view_function)
        @jwt_required()
        def wrapper(*args, **kwargs):
            user, error = get_active_jwt_user()
            if error is not None:
                return jsonify({"error": error}), 401
            if user.role not in allowed_roles:
                return jsonify({"error": "Forbidden: insufficient permissions"}), 403
            return view_function(*args, **kwargs)

        return wrapper

    return decorator


def find_user_by_username(username):
    """Find a user by username without exposing credentials."""

    if not isinstance(username, str) or not username.strip():
        return None
    return db.session.execute(
        db.select(User)
        .where(func.lower(User.username) == username.strip().casefold())
        .limit(1)
    ).scalar_one_or_none()


def active_administrator_count():
    """Count active administrator accounts to avoid removing the final one."""

    return db.session.execute(
        db.select(func.count())
        .select_from(User)
        .where(
            User.role == ROLE_SECURITY_ADMINISTRATOR,
            User.account_status == "Active",
        )
    ).scalar_one()


def owned_asset_count(user_id):
    """Count assets protected by the existing owner_id foreign key."""

    return db.session.execute(
        db.select(func.count())
        .select_from(Asset)
        .where(Asset.owner_id == user_id)
    ).scalar_one()


def user_role_response(user):
    return {
        "user_id": user.id,
        "role": user.role,
        "permissions": list(USER_PERMISSIONS.get(user.role, ())),
        "scope": "Users and Identity Management",
    }


def change_user_role(user_id, operation):
    """Keep a single primary role; removal restores ordinary self-service."""
    user = db.session.get(User, user_id)
    if user is None:
        return jsonify({"error": "User not found"}), 404

    if operation == "remove":
        if request.get_data():
            return jsonify({"error": "Role removal does not accept a request body"}), 400
        new_role = ROLE_REGULAR_EMPLOYEE
    else:
        data = request.get_json(silent=True)
        if (not isinstance(data, dict) or set(data) != {"role"}
                or not isinstance(data["role"], str)):
            return jsonify({"error": "Exactly one JSON role field is required"}), 400
        new_role = data["role"].strip()
        if new_role not in USER_ROLES:
            return jsonify({"error": "Invalid role"}), 400
        if operation == "assign" and user.role != ROLE_REGULAR_EMPLOYEE:
            return jsonify({"error": "An elevated role is already assigned; use PUT"}), 409

    previous_role = user.role
    if previous_role == new_role:
        return jsonify({"error": "No role changes detected"}), 400

    # A conditional SQL update checks the administrator count in the same
    # database statement as the mutation, including concurrent SQLite writers.
    statement = db.update(User).where(User.id == user_id, User.role == previous_role)
    if (previous_role == ROLE_SECURITY_ADMINISTRATOR
            and user.account_status == "Active"):
        admin_count = (db.select(func.count()).select_from(User)
                       .where(User.role == ROLE_SECURITY_ADMINISTRATOR,
                              User.account_status == "Active").scalar_subquery())
        statement = statement.where(admin_count > 1)
    result = db.session.execute(statement.values(role=new_role),
                                execution_options={"synchronize_session": False})
    if result.rowcount != 1:
        db.session.rollback()
        return jsonify({"error": "Role change conflicts with current state; at least one active Security Administrator must remain"}), 409
    NotificationService.security_team("System Notification", "User role changed",
                                      f"User {user_id} role assignment changed.", "Medium", administrators_only=True)
    commit_audited("ROLE_CHANGED", f"User {user_id}: {previous_role} -> {new_role}", "Users and Identity Management")
    db.session.refresh(user)
    return jsonify({"message": "User role changed successfully",
                    "previous_role": previous_role, **user_role_response(user)}), 200


ASSET_TYPES = (
    "Server",
    "Workstation",
    "Database",
    "Application",
    "Network Device",
    "Cloud Resource",
)
ASSET_CRITICALITIES = ("Low", "Medium", "High", "Critical")
ASSET_STATUSES = ("Active", "Inactive", "Under Maintenance")
ASSET_REQUIRED_FIELDS = {
    "name",
    "asset_type",
    "ip_address",
    "department",
    "owner",
    "criticality",
}
ASSET_WRITABLE_FIELDS = ASSET_REQUIRED_FIELDS | {
    "operating_system",
    "location",
    "owner_id",
    "status",
}
ASSET_TEXT_LIMITS = {
    "name": 100,
    "department": 100,
    "owner": 100,
    "operating_system": 100,
    "location": 100,
}


def serialize_asset(asset):
    """Return every public Asset field in one consistent JSON shape."""

    return {
        "id": asset.id,
        "name": asset.name,
        "asset_type": asset.asset_type,
        "ip_address": asset.ip_address,
        "operating_system": asset.operating_system,
        "department": asset.department,
        "department_id": asset.department_id,
        "owner": asset.owner,
        "owner_id": asset.owner_id,
        "location": asset.location,
        "criticality": asset.criticality,
        "status": asset.status,
    }


def serialize_asset_history(entry):
    """Decode the JSON change record while preserving malformed legacy data."""

    try:
        changes = json.loads(entry.changes)
    except (TypeError, json.JSONDecodeError):
        changes = {"raw": entry.changes}

    return {
        "id": entry.id,
        "asset_id": entry.asset_id,
        "action": entry.action,
        "timestamp": serialize_user_timestamp(entry.timestamp),
        "user_id": entry.user_id,
        "changes": changes,
    }


def normalize_asset_choice(value, allowed_values, field):
    """Validate a fixed asset value and return its canonical spelling."""

    if (not isinstance(value, str) or not value.strip()
            or contains_control_characters(value)):
        return None, f"Invalid {field}"

    normalized_values = {item.casefold(): item for item in allowed_values}
    normalized = normalized_values.get(value.strip().casefold())
    if normalized is None:
        return None, f"Invalid {field}"
    return normalized, None


def normalize_asset_text(value, field, *, optional=False):
    """Validate string fields without silently converting invalid values."""

    if optional and value is None:
        return None, None
    if (not isinstance(value, str) or not value.strip()
            or contains_control_characters(value)):
        return None, f"Invalid {field}"

    cleaned_value = value.strip()
    if len(cleaned_value) > ASSET_TEXT_LIMITS[field]:
        return None, f"{field} too long"
    return cleaned_value, None


def find_unique_owner_from_text(owner_text):
    """Use a user relationship only when the legacy owner text is unambiguous."""

    identifier = owner_text.casefold()
    matches = db.session.execute(
        db.select(User)
        .where(
            or_(
                func.lower(User.full_name) == identifier,
                func.lower(User.username) == identifier,
                func.lower(User.email) == identifier,
            )
        )
        .limit(2)
    ).scalars().all()
    return matches[0] if len(matches) == 1 else None


def resolve_asset_owner(owner_id):
    """Validate an optional owner_id and resolve it to an existing User."""

    if owner_id is None:
        return None, None
    if (isinstance(owner_id, bool) or not isinstance(owner_id, int)
            or not 0 < owner_id <= 9223372036854775807):
        return None, "owner_id must be a positive integer or null"

    owner_user = db.session.get(User, owner_id)
    if owner_user is None:
        return None, "Owner user not found"
    return owner_user, None


def owner_identifiers(user):
    """Return accepted textual identifiers for a User referenced by owner_id."""

    return {
        user.full_name.casefold(),
        user.username.casefold(),
        user.email.casefold(),
    }


def validate_asset_payload(data, *, creating):
    """Validate and normalize Asset create/update input without committing it."""

    if not isinstance(data, dict):
        return None, "JSON object required"

    if creating:
        missing_fields = sorted(ASSET_REQUIRED_FIELDS - set(data))
        if missing_fields:
            return None, "Missing required fields: " + ", ".join(missing_fields)
    elif not data:
        return None, "At least one asset field is required"

    unknown_fields = sorted(set(data) - ASSET_WRITABLE_FIELDS)
    if unknown_fields:
        return None, "Unsupported asset fields: " + ", ".join(unknown_fields)

    values = {}
    for field in ("name", "department", "owner"):
        if field in data:
            value, error = normalize_asset_text(data[field], field)
            if error is not None:
                return None, error
            values[field] = value

    for field in ("operating_system", "location"):
        if field in data:
            value, error = normalize_asset_text(data[field], field, optional=True)
            if error is not None:
                return None, error
            values[field] = value

    if "asset_type" in data:
        value, error = normalize_asset_choice(data["asset_type"], ASSET_TYPES, "asset_type")
        if error is not None:
            return None, error
        values["asset_type"] = value

    if "ip_address" in data:
        if not isinstance(data["ip_address"], str) or not data["ip_address"].strip():
            return None, "Invalid IP address"
        try:
            values["ip_address"] = str(ipaddress.ip_address(data["ip_address"].strip()))
        except ValueError:
            return None, "Invalid IP address"

    if "criticality" in data:
        value, error = normalize_asset_choice(
            data["criticality"], ASSET_CRITICALITIES, "criticality"
        )
        if error is not None:
            return None, error
        values["criticality"] = value

    if creating or "status" in data:
        value, error = normalize_asset_choice(
            data.get("status", "Active"), ASSET_STATUSES, "status"
        )
        if error is not None:
            return None, error
        values["status"] = value

    supplied_owner = None
    if "owner_id" in data:
        supplied_owner, error = resolve_asset_owner(data["owner_id"])
        if error is not None:
            return None, error
        values["owner_id"] = supplied_owner.id if supplied_owner is not None else None

    if supplied_owner is not None:
        if "owner" in values and values["owner"].casefold() not in owner_identifiers(supplied_owner):
            return None, "owner must identify the supplied owner_id"
        values["owner"] = supplied_owner.full_name
    elif "owner" in values and "owner_id" not in data:
        matched_owner = find_unique_owner_from_text(values["owner"])
        values["owner_id"] = matched_owner.id if matched_owner is not None else None

    return values, None


def current_asset_actor_id():
    """Return the authenticated user ID after the asset RBAC decorator runs."""

    return int(get_jwt_identity())


def asset_by_id(asset_id):
    """Out-of-range URL identifiers are missing resources, not SQLite errors."""
    return db.session.get(Asset, asset_id) if 0 < asset_id <= 9223372036854775807 else None


def link_asset_department(asset):
    key = asset.department.casefold()
    # SQLite serializes this upsert, including concurrent creates in a new department.
    db.session.execute(sqlite_insert(Department).values(name=asset.department, name_key=key)
                       .on_conflict_do_nothing(index_elements=["name_key"]))
    department = db.session.execute(
        db.select(Department).where(Department.name_key == key)
    ).scalar_one_or_none()
    asset.department_id = department.id


def next_asset_identifier():
    """Evaluate inside INSERT so concurrent SQLite writers cannot reuse history IDs."""
    active = db.select(func.max(Asset.id)).scalar_subquery()
    historical = db.select(func.max(AssetHistory.asset_id)).scalar_subquery()
    return func.max(func.coalesce(active, 0), func.coalesce(historical, 0)) + 1


def record_asset_history(asset_id, action, user_id, changes):
    """Queue an immutable history record in the same transaction as the action."""

    db.session.add(
        AssetHistory(
            asset_id=asset_id,
            action=action,
            timestamp=datetime.now(timezone.utc),
            user_id=user_id,
            changes=json.dumps(changes, sort_keys=True),
        )
    )


def changed_asset_fields(before, after):
    """Return a focused before/after diff for asset update history."""

    return {
        field: {"before": before[field], "after": after[field]}
        for field in before
        if before[field] != after[field]
    }


def invalidate_asset_list():
    cache = current_app.extensions.get("asset_list_cache")
    if cache is not None:
        cache.invalidate()


# API 1: Create an asset
@app.route("/assets", methods=["POST"])
@app.route("/Fatima-Bazzoun-Zeina/assets", methods=["POST"])
@require_asset_roles(ROLE_SECURITY_ADMINISTRATOR)
def create_asset():
    values, error = validate_asset_payload(request.get_json(silent=True), creating=True)
    if error is not None:
        return jsonify({"error": error}), 400

    asset = Asset(id=next_asset_identifier(), **values)
    try:
        link_asset_department(asset)
        db.session.add(asset)
        db.session.flush()
        record_asset_history(
            asset.id, "created", current_asset_actor_id(), {"after": serialize_asset(asset)},
        )
        commit_audited("ASSET_CREATED", f"Asset {asset.id} created", "Asset Management")
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Asset conflicts with current ownership or department records"}), 409

    invalidate_asset_list()
    return jsonify({
        "message": "Asset created successfully",
        "asset_id": asset.id,
        "asset": serialize_asset(asset),
    }), 201


# API 2: Retrieve all assets
@app.route("/assets", methods=["GET"])
@app.route("/Fatima-Bazzoun-Zeina/assets", methods=["GET"])
@require_asset_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_AUDITOR)
def get_assets():
    cache = current_app.extensions.get("asset_list_cache")
    if cache is None:
        return asset_list_response(), 200

    body, status = cache.get(lambda: asset_list_response().get_data())
    return current_app.response_class(body, mimetype="application/json", headers={
        "X-Asset-Cache": status,
        "Cache-Control": "no-store",
    })


def asset_list_response():
    assets = db.session.execute(
        db.select(Asset).order_by(Asset.id.asc())
    ).scalars().all()
    return jsonify([serialize_asset(asset) for asset in assets])


# API 3: Retrieve a specific asset by ID
@app.route("/assets/<int:asset_id>", methods=["GET"])
@app.route("/Fatima-Bazzoun-Zeina/assets/<int:asset_id>", methods=["GET"])
@require_asset_roles(
    ROLE_SECURITY_ADMINISTRATOR,
    ROLE_SECURITY_ANALYST,
    ROLE_AUDITOR,
)
def get_asset(asset_id):
    asset = asset_by_id(asset_id)
    if asset is None:
        return jsonify({"error": "Asset not found"}), 404
    return jsonify(serialize_asset(asset)), 200


# API 4: Update Asset
@app.route("/assets/<int:asset_id>", methods=["PUT"])
@app.route("/Fatima-Bazzoun-Zeina/assets/<int:asset_id>", methods=["PUT"])
@require_asset_roles(ROLE_SECURITY_ADMINISTRATOR)
def update_asset(asset_id):
    asset = asset_by_id(asset_id)
    if asset is None:
        return jsonify({"error": "Asset not found"}), 404

    values, error = validate_asset_payload(request.get_json(silent=True), creating=False)
    if error is not None:
        return jsonify({"error": error}), 400

    before = serialize_asset(asset)
    for field, value in values.items():
        setattr(asset, field, value)
    after = serialize_asset(asset)
    changes = changed_asset_fields(before, after)
    if not changes:
        return jsonify({"error": "No changes detected"}), 400

    try:
        if "department" in values:
            link_asset_department(asset)
            # Include the relationship change as well as the legacy department text.
            changes = changed_asset_fields(before, serialize_asset(asset))
        record_asset_history(asset.id, "updated", current_asset_actor_id(), changes)
        commit_audited("ASSET_UPDATED", f"Asset {asset.id} updated", "Asset Management")
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Asset conflicts with current ownership or department records"}), 409
    invalidate_asset_list()
    return jsonify({
        "message": "Asset updated successfully",
        "asset_id": asset.id,
        "asset": serialize_asset(asset),
    }), 200


# API 5: Delete Asset
@app.route("/assets/<int:asset_id>", methods=["DELETE"])
@app.route("/Fatima-Bazzoun-Zeina/assets/<int:asset_id>", methods=["DELETE"])
@require_asset_roles(ROLE_SECURITY_ADMINISTRATOR)
def delete_asset(asset_id):
    asset = asset_by_id(asset_id)
    if asset is None:
        return jsonify({"error": "Asset not found"}), 404

    before = serialize_asset(asset)
    record_asset_history(
        asset.id,
        "deleted",
        current_asset_actor_id(),
        {"before": before},
    )
    db.session.delete(asset)
    try:
        commit_audited("ASSET_DELETED", f"Asset {asset_id} deleted", "Asset Management")
    except IntegrityError:
        db.session.rollback()
        return jsonify({
            "error": "Cannot delete asset because related records still exist"
        }), 409

    invalidate_asset_list()
    return jsonify({
        "message": "Asset deleted successfully",
        "asset_id": asset_id,
    }), 200


# API 6: Search Assets
@app.route("/assets/search", methods=["GET"])
@app.route("/Fatima-Bazzoun-Zeina/assets/search", methods=["GET"])
@require_asset_roles(
    ROLE_SECURITY_ADMINISTRATOR,
    ROLE_SECURITY_ANALYST,
    ROLE_AUDITOR,
)
def search_assets():
    allowed_filters = {"name", "asset_type", "ip_address", "department", "criticality"}
    filters = request.args.to_dict()

    if any(len(request.args.getlist(key)) != 1 for key in request.args):
        return jsonify({"error": "Search parameters must not be repeated"}), 400

    if not filters:
        return jsonify({"error": "At least one search parameter is required"}), 400

    for key, value in filters.items():
        if (key not in allowed_filters or not isinstance(value, str) or not value.strip()
                or contains_control_characters(value) or len(value) > 100):
            return jsonify({"error": "Invalid search parameter"}), 400
        filters[key] = value.strip()

    if "criticality" in filters:
        criticality, error = normalize_asset_choice(
            filters["criticality"], ASSET_CRITICALITIES, "criticality"
        )
        if error is not None:
            return jsonify({"error": error}), 400
        filters["criticality"] = criticality

    if "ip_address" in filters:
        try:
            filters["ip_address"] = str(ipaddress.ip_address(filters["ip_address"]))
        except ValueError:
            return jsonify({"error": "Invalid IP address"}), 400

    query = db.select(Asset)
    if "name" in filters:
        query = query.where(Asset.name.icontains(filters["name"], autoescape=True))
    if "asset_type" in filters:
        query = query.where(Asset.asset_type.icontains(filters["asset_type"], autoescape=True))
    if "ip_address" in filters:
        query = query.where(Asset.ip_address == filters["ip_address"])
    if "department" in filters:
        query = query.where(Asset.department.icontains(filters["department"], autoescape=True))
    if "criticality" in filters:
        query = query.where(Asset.criticality == filters["criticality"])

    assets = db.session.execute(query.order_by(Asset.id.asc())).scalars().all()
    return jsonify([serialize_asset(asset) for asset in assets]), 200


# Assignment role requirement: administrators can view asset history,
# including the recorded creation/update/deletion events after deletion.
@app.route("/assets/<int:asset_id>/history", methods=["GET"])
@app.route("/Fatima-Bazzoun-Zeina/assets/<int:asset_id>/history", methods=["GET"])
@require_asset_roles(ROLE_SECURITY_ADMINISTRATOR)
def get_asset_history(asset_id):
    if not 0 < asset_id <= 9223372036854775807:
        return jsonify({"error": "Asset not found"}), 404
    history = db.session.execute(
        db.select(AssetHistory)
        .where(AssetHistory.asset_id == asset_id)
        .order_by(AssetHistory.timestamp.asc(), AssetHistory.id.asc())
    ).scalars().all()

    if not history and db.session.get(Asset, asset_id) is None:
        return jsonify({"error": "Asset not found"}), 404

    return jsonify({
        "asset_id": asset_id,
        "history": [serialize_asset_history(entry) for entry in history],
    }), 200



# USER LOGIN API
@app.route("/Fatima-Bazzoun-Zeina/users/login", methods=["POST"])
def login():

    data = request.get_json(silent=True)

    # 1. Validate JSON request
    if not isinstance(data, dict):
        return jsonify({"error": "JSON object required"}), 400

    if set(data) - {"username", "email", "password"}:
        return jsonify({"error": "Only username or email, and password are accepted"}), 400
    if "username" in data and "email" in data:
        return jsonify({"error": "Supply username or email, not both"}), 400

    # 2. Accept either username or email
    identifier = data.get("username")

    if identifier is None:
        identifier = data.get("email")

    password = data.get("password")

    # 3. Validate required fields
    if (
        not isinstance(identifier, str)
        or not identifier.strip()
        or not isinstance(password, str)
        or not password
    ):
        return jsonify({
            "error": "Username/email and password required"
        }), 400

    if len(identifier.strip()) > 120 or len(password) > MAX_PASSWORD_LENGTH:
        return jsonify({"error": "Login field too long"}), 400

    identifier = identifier.strip().lower()

    # 4. Search by username OR email
    user = db.session.execute(
        db.select(User).where(
            or_(
                func.lower(User.username) == identifier,
                func.lower(User.email) == identifier
            )
        )
    ).scalar_one_or_none()

    if (
        user is None
        or user.account_status != "Active"
        or user.role not in USER_ROLES
        or not check_password_hash(user.password_hash, password)
    ):
        return jsonify({
            "error": "Invalid credentials"
        }), 401

    token = create_access_token(identity=str(user.id))
    user.last_login_at = datetime.now(timezone.utc)
    g.audit_user_id = user.id
    commit_audited("LOGIN_SUCCESS", "Account authenticated successfully", "Users and Identity Management")

    return jsonify({
        "message": "Login successful",
        "access_token": token,
        "role": user.role
    }), 200

# API 3: Update User Information
@app.route("/Fatima-Bazzoun-Zeina/users/<int:user_id>", methods=["PUT"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_REGULAR_EMPLOYEE)
def update_user(user_id):
    current_user, _error = get_active_jwt_user()

    if (
        current_user.role == ROLE_REGULAR_EMPLOYEE
        and current_user.id != user_id
    ):
        return jsonify({"error": "Forbidden: users may update only their own profile"}), 403

    user = db.session.get(User, user_id)
    if user is None:
        return jsonify({"error": "User not found"}), 404

    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data:
        return jsonify({"error": "At least one JSON profile field is required"}), 400

    unknown_fields = sorted(set(data) - USER_PROFILE_FIELDS)
    if unknown_fields:
        return jsonify({
            "error": "Only full_name, email, and department can be updated"
        }), 400

    updates = {}
    for field, value in data.items():
        if (not isinstance(value, str) or not value.strip()
                or contains_control_characters(value)):
            return jsonify({"error": f"Invalid {field}"}), 400

        cleaned_value = value.strip()
        maximum_length = 120 if field == "email" else 100
        if len(cleaned_value) > maximum_length:
            return jsonify({"error": f"{field} too long"}), 400

        if field == "email":
            cleaned_value = cleaned_value.casefold()
            if not valid_user_email(cleaned_value):
                return jsonify({"error": "Invalid email"}), 400
            existing = db.session.execute(
                db.select(User).where(
                    func.lower(User.email) == cleaned_value,
                    User.id != user_id
                )
            ).scalar_one_or_none()
            if existing is not None:
                return jsonify({"error": "Email already registered"}), 409

        updates[field] = cleaned_value

    if all(getattr(user, field) == value for field, value in updates.items()):
        return jsonify({"error": "No changes detected"}), 400

    for field, value in updates.items():
        setattr(user, field, value)
    try:
        commit_audited("USER_UPDATED", f"User {user_id} profile updated", "Users and Identity Management")
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Email already registered"}), 409

    return jsonify({
        "message": "User updated successfully",
        "user": serialize_user(user)
    }), 200


# API 4: Delete User
@app.route("/Fatima-Bazzoun-Zeina/users/<int:user_id>", methods=["DELETE"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR)
def delete_user(user_id):
    current_user, _error = get_active_jwt_user()
    user = db.session.get(User, user_id)
    if user is None:
        return jsonify({"error": "User not found"}), 404

    if current_user.id == user.id:
        return jsonify({"error": "Administrators cannot delete their own account"}), 400

    if (
        user.role == ROLE_SECURITY_ADMINISTRATOR
        and user.account_status == "Active"
        and active_administrator_count() <= 1
    ):
        return jsonify({
            "error": "At least one active Security Administrator account must remain"
        }), 409

    if owned_asset_count(user.id):
        return jsonify({
            "error": "Cannot delete user while assets are assigned; reassign owned assets first"
        }), 409

    history_exists = db.session.execute(
        db.select(AssetHistory.id).where(AssetHistory.user_id == user.id).limit(1)
    ).first()
    if history_exists:
        return jsonify({"error": "Cannot delete user while asset history references the account"}), 409

    statement = db.delete(User).where(User.id == user.id, User.role == user.role)
    if user.role == ROLE_SECURITY_ADMINISTRATOR and user.account_status == "Active":
        admin_count = (db.select(func.count()).select_from(User)
                       .where(User.role == ROLE_SECURITY_ADMINISTRATOR,
                              User.account_status == "Active").scalar_subquery())
        statement = statement.where(admin_count > 1)
    try:
        result = db.session.execute(statement,
                                    execution_options={"synchronize_session": False})
        if result.rowcount != 1:
            db.session.rollback()
            return jsonify({"error": "User deletion conflicts with current administrator state"}), 409
        commit_audited("USER_DELETED", f"User {user_id} deleted", "Users and Identity Management")
    except IntegrityError:
        db.session.rollback()
        return jsonify({
            "error": "Cannot delete user because related records still exist"
        }), 409

    return jsonify({
        "message": "User deleted successfully",
        "user_id": user_id,
    }), 200


# API 5: Retrieve All Users
@app.route("/Fatima-Bazzoun-Zeina/users", methods=["GET"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_AUDITOR)
def get_users():
    # Select the public fields directly so the list never loads password hashes
    # or creates one ORM object for each user.
    users = db.session.execute(db.select(
        User.id, User.full_name, User.username, User.email, User.department,
        User.role, User.account_status, User.created_at, User.last_login_at,
    ).order_by(User.id.asc()))
    return jsonify({"users": [serialize_user(user) for user in users]}), 200


# API 6: Retrieve User By Username
@app.route("/Fatima-Bazzoun-Zeina/users/<username>", methods=["GET"])
@require_user_roles(
    ROLE_SECURITY_ADMINISTRATOR,
    ROLE_REGULAR_EMPLOYEE,
    ROLE_AUDITOR,
)
def get_user_by_username(username):
    current_user, _error = get_active_jwt_user()
    user = find_user_by_username(username)
    if user is None:
        return jsonify({"error": "User not found"}), 404

    if (
        current_user.role == ROLE_REGULAR_EMPLOYEE
        and current_user.id != user.id
    ):
        return jsonify({"error": "Forbidden: users may view only their own profile"}), 403

    return jsonify({"user": serialize_user(user)}), 200


# USER REGISTRATION API
@app.route("/Fatima-Bazzoun-Zeina/users/register", methods=["POST"])
@jwt_required(optional=True)
def register_user():

    # Optional JWT does not mean an authenticated caller bypasses RBAC. Public
    # callers can self-register; supplied tokens must belong to active permitted
    # accounts even when the requested new account is an ordinary employee.
    caller = None
    if get_jwt_identity() is not None:
        caller, error = get_active_jwt_user()
        if error is not None:
            return jsonify({"error": error}), 401
        if caller.role not in (ROLE_SECURITY_ADMINISTRATOR, ROLE_REGULAR_EMPLOYEE):
            return jsonify({"error": "Forbidden: insufficient permissions"}), 403

    data = request.get_json(silent=True)

    # 1. Check that the request contains JSON
    if not isinstance(data, dict):
        return jsonify({"error": "JSON object required"}), 400

    # 2. Validate required fields
    required_fields = [
        "full_name",
        "username",
        "email",
        "password",
        "department",
        "role"
    ]
    if set(data) - set(required_fields):
        return jsonify({"error": "Unsupported registration fields"}), 400

    for field in required_fields:
        if not isinstance(data.get(field), str) or not data[field].strip():
            return jsonify({
                "error": f"Missing or invalid field: {field}"
            }), 400
        if field != "password" and contains_control_characters(data[field]):
            return jsonify({"error": f"Invalid {field}"}), 400

    # 3. Read user-provided information
    full_name = data["full_name"].strip()
    username = data["username"].strip()
    email = data["email"].strip().lower()
    password = data["password"]
    department = data["department"].strip()
    role = data["role"].strip()

    # 4. Check database field lengths
    if (
        len(full_name) > 100
        or len(username) > 80
        or len(email) > 120
        or len(department) > 100
    ):
        return jsonify({"error": "Field too long"}), 400

    # 5. Validate email format
    if not valid_user_email(email):
        return jsonify({"error": "Invalid email format"}), 400

    # 6. Validate username format
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,80}", username):
        return jsonify({"error": "Invalid username"}), 400

    # 7. Validate password
    if len(password) < 8:
        return jsonify({
            "error": "Password must be at least 8 characters"
        }), 400
    if len(password) > MAX_PASSWORD_LENGTH:
        return jsonify({"error": "Password too long"}), 400

    # 8. Check allowed roles
    if role not in USER_ROLES:
        return jsonify({"error": "Invalid role"}), 400

    # Public registration must not grant privileged roles
    if role != ROLE_REGULAR_EMPLOYEE and (
        caller is None or caller.role != ROLE_SECURITY_ADMINISTRATOR
    ):
        return jsonify({"error": "Administrator authorization required"}), 403

    # 9. Check username uniqueness
    existing_username = db.session.execute(
        db.select(User).where(
            func.lower(User.username) == username.lower()
        )
    ).scalar_one_or_none()

    if existing_username:
        return jsonify({"error": "Username already exists"}), 409

    # Check if email is already used by another account
    existing_email = db.session.execute(
        db.select(User).where(
            func.lower(User.email) == email
        )
    ).scalars().first()

    if existing_email is not None:
        return jsonify({
            "error": "Email already registered"
        }), 409

    #  Save user with a hashed password
    new_user = User(
        full_name=full_name,
        username=username,
        email=email,
        password_hash=generate_password_hash(password),
        department=department,
        role=role,
        account_status="Active"
    )

    try:
        db.session.add(new_user)
        db.session.flush()
        commit_audited("USER_CREATED", f"User {new_user.id} created", "Users and Identity Management")

    except IntegrityError:
        db.session.rollback()
        return jsonify({
            "error": "Username or email already exists"
        }), 409

    # 12. Return successful response
    return jsonify({
        "message": "User registered successfully",
        "user_id": new_user.id,
        "username": new_user.username,
        "email": new_user.email,
        "role": new_user.role,
        "created_at": serialize_user_timestamp(new_user.created_at),
        "last_login_at": serialize_user_timestamp(new_user.last_login_at),
    }), 201


@app.route("/Fatima-Bazzoun-Zeina/roles", methods=["GET"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_AUDITOR)
def get_roles():
    return jsonify({
        "scope": "Users and Identity Management",
        "roles": [{"name": role, "permissions": list(USER_PERMISSIONS[role])}
                  for role in USER_ROLES],
    }), 200


@app.route("/Fatima-Bazzoun-Zeina/users/<int:user_id>/role", methods=["GET"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_AUDITOR, ROLE_REGULAR_EMPLOYEE)
def get_user_role(user_id):
    current_user, _error = get_active_jwt_user()
    if current_user.role == ROLE_REGULAR_EMPLOYEE and current_user.id != user_id:
        return jsonify({"error": "Forbidden: users may view only their own role"}), 403
    user = db.session.get(User, user_id)
    if user is None:
        return jsonify({"error": "User not found"}), 404
    return jsonify(user_role_response(user)), 200


@app.route("/Fatima-Bazzoun-Zeina/users/<int:user_id>/role", methods=["POST"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR)
def assign_user_role(user_id):
    return change_user_role(user_id, "assign")


@app.route("/Fatima-Bazzoun-Zeina/users/<int:user_id>/role", methods=["PUT"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR)
def update_user_role(user_id):
    return change_user_role(user_id, "update")


@app.route("/Fatima-Bazzoun-Zeina/users/<int:user_id>/role", methods=["DELETE"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR)
def remove_user_role(user_id):
    return change_user_role(user_id, "remove")

INCIDENT_SEVERITIES = ("Low", "Medium", "High", "Critical")
INCIDENT_STATUSES = ("Open", "Under Investigation", "Mitigated", "Resolved", "Closed")
INCIDENT_CREATE_FIELDS = {"title", "description", "category", "severity", "reporter_id", "asset_id"}


def require_incident_roles(*roles):
    def decorator(view):
        @wraps(view)
        @jwt_required()
        def wrapper(*args, **kwargs):
            try:
                user_id = int(get_jwt_identity())
            except (TypeError, ValueError):
                return jsonify({"error": "Invalid user identity"}), 401
            if not 0 < user_id <= 9223372036854775807:
                return jsonify({"error": "Invalid user identity"}), 401
            user = db.session.get(User, user_id)
            if user is not None:
                g.audit_user_id = user.id
            if user is None or user.account_status != "Active":
                return jsonify({"error": "Invalid or inactive account"}), 401
            if user.role not in roles:
                return jsonify({"error": "Forbidden: insufficient permissions"}), 403
            return view(*args, **kwargs)
        return wrapper
    return decorator


def serialize_note(note):
    return {"id": note.id, "incident_id": note.incident_id, "analyst_id": note.analyst_id,
            "content": note.content, "created_at": serialize_user_timestamp(note.created_at)}


def serialize_incident(incident):
    return {"id": incident.id, "title": incident.title, "description": incident.description,
            "category": incident.category, "severity": incident.severity,
            "reporter_id": incident.reporter_id, "asset_id": incident.asset_id,
            "assigned_analyst_id": incident.assigned_analyst_id, "status": incident.status,
            "created_at": serialize_user_timestamp(incident.created_at),
            "resolved_at": serialize_user_timestamp(incident.resolved_at),
            "notes": [serialize_note(note) for note in incident.notes]}


def incident_text(value, field, limit, *, multiline=False):
    if not isinstance(value, str) or not value.strip():
        return None, f"Missing or invalid {field}"
    if len(value.strip()) > limit:
        return None, f"{field} too long"
    if any((ord(c) < 32 and not (multiline and c in "\n\r\t")) or ord(c) == 127 for c in value):
        return None, f"Invalid {field}"
    return value.strip(), None


def valid_record_id(value):
    return isinstance(value, int) and not isinstance(value, bool) and 0 < value <= 9223372036854775807


def incident_access(incident_id):
    """Authorize the record as well as its endpoint; never embed confidential Asset data."""
    incident = db.session.get(Incident, incident_id) if valid_record_id(incident_id) else None
    if incident is None:
        return None, (jsonify({"error": "Incident not found"}), 404)
    user = db.session.get(User, int(get_jwt_identity()))
    if user.role == ROLE_REGULAR_EMPLOYEE and incident.reporter_id != user.id:
        return None, (jsonify({"error": "Forbidden: users may view only their own reported incidents"}), 403)
    if user.role == ROLE_SECURITY_ANALYST and incident.assigned_analyst_id != user.id:
        return None, (jsonify({"error": "Forbidden: incident is not assigned to this analyst"}), 403)
    return incident, None


@app.route("/Fatima-Bazzoun-Zeina/incidents", methods=["POST"])
@require_incident_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_REGULAR_EMPLOYEE)
def create_incident():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "JSON object required"}), 400
    missing = sorted(INCIDENT_CREATE_FIELDS - set(data))
    if missing:
        return jsonify({"error": "Missing required fields: " + ", ".join(missing)}), 400
    if set(data) != INCIDENT_CREATE_FIELDS:
        return jsonify({"error": "Unsupported incident fields"}), 400
    values = {}
    for field, limit in (("title", 200), ("description", 10000), ("category", 100)):
        values[field], error = incident_text(data[field], field, limit, multiline=field == "description")
        if error:
            return jsonify({"error": error}), 400
    values["severity"], error = normalize_asset_choice(data["severity"], INCIDENT_SEVERITIES, "severity")
    if error:
        return jsonify({"error": error}), 400
    for field in ("reporter_id", "asset_id"):
        if not valid_record_id(data[field]):
            return jsonify({"error": f"{field} must be a positive integer"}), 400
        values[field] = data[field]
    actor = db.session.get(User, int(get_jwt_identity()))
    if actor.role == ROLE_REGULAR_EMPLOYEE and values["reporter_id"] != actor.id:
        return jsonify({"error": "Forbidden: users must report as themselves"}), 403
    reporter = db.session.get(User, values["reporter_id"])
    if reporter is None or reporter.account_status != "Active":
        return jsonify({"error": "Reporter must be an existing active user"}), 400
    if db.session.get(Asset, values["asset_id"]) is None:
        return jsonify({"error": "Affected asset not found"}), 400
    incident = Incident(**values, status="Open")
    db.session.add(incident)
    try:
        db.session.flush()
        commit_audited("INCIDENT_CREATED", f"Incident {incident.id} created", "Incident Management")
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Incident conflicts with current User or Asset records"}), 409
    return jsonify({"message": "Incident created successfully", "incident_id": incident.id,
                    "incident": serialize_incident(incident)}), 201


@app.route("/Fatima-Bazzoun-Zeina/incidents", methods=["GET"])
@require_incident_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_AUDITOR)
def get_incidents():
    incidents = db.session.execute(db.select(Incident).order_by(Incident.id)).scalars().all()
    return jsonify([serialize_incident(incident) for incident in incidents]), 200


@app.route("/Fatima-Bazzoun-Zeina/incidents/<int:incident_id>", methods=["GET"])
@require_incident_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_SECURITY_ANALYST, ROLE_AUDITOR, ROLE_REGULAR_EMPLOYEE)
def get_incident(incident_id):
    incident, error = incident_access(incident_id)
    return error if error is not None else (jsonify(serialize_incident(incident)), 200)


@app.route("/Fatima-Bazzoun-Zeina/incidents/<int:incident_id>/assign", methods=["PUT"])
@require_incident_roles(ROLE_SECURITY_ADMINISTRATOR)
def assign_incident(incident_id):
    incident, error = incident_access(incident_id)
    if error is not None:
        return error
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or set(data) != {"analyst_id"} or not valid_record_id(data["analyst_id"]):
        return jsonify({"error": "Exactly one positive integer analyst_id is required"}), 400
    analyst = db.session.get(User, data["analyst_id"])
    if analyst is None or analyst.role != ROLE_SECURITY_ANALYST or analyst.account_status != "Active":
        return jsonify({"error": "Assigned user must be an active Security Analyst"}), 400
    if incident.assigned_analyst_id == analyst.id:
        return jsonify({"error": "Incident is already assigned to this analyst"}), 409
    incident.assigned_analyst_id = analyst.id
    try:
        NotificationService.enqueue(analyst.id, "Incident assigned", f"Incident {incident.id} was assigned to you.",
                                    "Incident Assignment", incident.severity)
        commit_audited("INCIDENT_ASSIGNED", f"Incident {incident.id} assigned to analyst {analyst.id}", "Incident Management")
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Assignment conflicts with current User records"}), 409
    return jsonify({"message": "Incident assigned successfully", "incident_id": incident.id,
                    "incident": serialize_incident(incident)}), 200


@app.route("/Fatima-Bazzoun-Zeina/incidents/<int:incident_id>/status", methods=["PUT"])
@require_incident_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_SECURITY_ANALYST)
def update_incident_status(incident_id):
    incident, error = incident_access(incident_id)
    if error is not None:
        return error
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or set(data) != {"status"}:
        return jsonify({"error": "Exactly one JSON status field is required"}), 400
    status, error = normalize_asset_choice(data["status"], INCIDENT_STATUSES, "status")
    if error:
        return jsonify({"error": error}), 400
    previous = incident.status
    index = INCIDENT_STATUSES.index(previous)
    if index == len(INCIDENT_STATUSES) - 1 or status != INCIDENT_STATUSES[index + 1]:
        return jsonify({"error": "Invalid transition; required lifecycle: Open -> Under Investigation -> Mitigated -> Resolved -> Closed"}), 409
    changes = {"status": status}
    if status == "Resolved":
        changes["resolved_at"] = datetime.now(timezone.utc)
    statement = db.update(Incident).where(Incident.id == incident.id, Incident.status == previous)
    actor = db.session.get(User, int(get_jwt_identity()))
    if actor.role == ROLE_SECURITY_ANALYST:
        statement = statement.where(Incident.assigned_analyst_id == actor.id)
    try:
        result = db.session.execute(statement.values(**changes), execution_options={"synchronize_session": False})
        if result.rowcount != 1:
            db.session.rollback()
            return jsonify({"error": "Incident status or assignment changed; retrieve it and retry"}), 409
        commit_audited("INCIDENT_STATUS_CHANGED", f"Incident {incident.id}: {previous} -> {status}", "Incident Management")
        db.session.refresh(incident)
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Incident status conflicts with current records"}), 409
    return jsonify({"message": "Incident status updated successfully", "incident_id": incident.id,
                    "incident": serialize_incident(incident)}), 200


@app.route("/Fatima-Bazzoun-Zeina/incidents/<int:incident_id>/notes", methods=["POST"])
@require_incident_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_SECURITY_ANALYST)
def add_incident_note(incident_id):
    incident, error = incident_access(incident_id)
    if error is not None:
        return error
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or set(data) != {"content"}:
        return jsonify({"error": "Exactly one JSON content field is required"}), 400
    content, error = incident_text(data["content"], "content", 10000, multiline=True)
    if error:
        return jsonify({"error": error}), 400
    note = InvestigationNote(incident_id=incident.id, analyst_id=int(get_jwt_identity()), content=content)
    db.session.add(note)
    try:
        db.session.flush()
        commit_audited("INVESTIGATION_NOTE_CREATED", f"Note {note.id} added to incident {incident.id}", "Incident Management")
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Investigation note conflicts with current Incident or User records"}), 409
    return jsonify({"message": "Investigation note added successfully", "incident_id": incident.id,
                    "note": serialize_note(note), "incident": serialize_incident(incident)}), 201


THREAT_TYPES = ("IP Address", "Domain", "File Hash", "Malware Signature", "Other Indicators")
THREAT_SEVERITIES = ("Low", "Medium", "High", "Critical")
THREAT_PROFILE_FIELDS = {"description", "severity", "source"}
THREAT_CREATE_FIELDS = THREAT_PROFILE_FIELDS | {"threat_type", "threat_value"}


def require_threat_roles(*roles):
    def decorator(view):
        @wraps(view)
        @jwt_required()
        def wrapper(*args, **kwargs):
            try:
                user_id = int(get_jwt_identity())
            except (TypeError, ValueError):
                return jsonify({"error": "Invalid user identity"}), 401
            if not valid_record_id(user_id):
                return jsonify({"error": "Invalid user identity"}), 401
            user = db.session.get(User, user_id)
            if user is not None:
                g.audit_user_id = user.id
            if user is None or user.account_status != "Active":
                return jsonify({"error": "Invalid or inactive account"}), 401
            if user.role not in roles:
                return jsonify({"error": "Forbidden: insufficient permissions"}), 403
            return view(*args, **kwargs)
        return wrapper
    return decorator


def serialize_threat(threat):
    return {"id": threat.id, "threat_type": threat.threat_type, "threat_value": threat.threat_value,
            "description": threat.description, "severity": threat.severity, "source": threat.source,
            "date_added": serialize_user_timestamp(threat.date_added)}


def normalize_threat_value(threat_type, value):
    value, error = incident_text(value, "threat_value", 2048)
    if error:
        return None, error
    if threat_type == "IP Address":
        try:
            # Scoped IPv6 identifies a local interface, not a reusable threat indicator.
            if "%" in value:
                raise ValueError
            value = str(ipaddress.ip_address(value))
        except ValueError:
            return None, "Invalid IP address threat value"
    elif threat_type == "Domain":
        value = value.rstrip(".").lower() if value.endswith(".") and not value.endswith("..") else value.lower()
        labels = value.split(".")
        if (len(value) > 253 or len(labels) < 2 or not any(c.isalpha() for c in labels[-1])
                or any(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) is None for label in labels)):
            return None, "Invalid domain threat value; provide a hostname, not a URL or IP address"
    elif threat_type == "File Hash":
        if len(value) not in (32, 40, 64) or re.fullmatch(r"[a-fA-F0-9]+", value) is None:
            return None, "Invalid file hash; expected MD5, SHA-1 or SHA-256 hexadecimal value"
        value = value.lower()
    return value, None


def threat_input(data, *, creating):
    if not isinstance(data, dict) or not data:
        return None, "Non-empty JSON object required"
    allowed = THREAT_CREATE_FIELDS if creating else THREAT_PROFILE_FIELDS
    if set(data) - allowed:
        return None, "Unsupported threat fields; updates permit only description, severity and source"
    if creating and allowed - set(data):
        return None, "Missing required fields: " + ", ".join(sorted(allowed - set(data)))
    values = {}
    for field in data:
        if field in ("threat_type", "severity"):
            choices = THREAT_TYPES if field == "threat_type" else THREAT_SEVERITIES
            values[field], error = normalize_asset_choice(data[field], choices, field)
        elif field == "threat_value":
            continue
        else:
            values[field], error = incident_text(data[field], field, 10000 if field == "description" else 200,
                                                 multiline=field == "description")
        if error:
            return None, error
    if creating:
        values["threat_value"], error = normalize_threat_value(values["threat_type"], data["threat_value"])
        if error:
            return None, error
    return values, None


def find_threat(threat_id):
    return db.session.get(Threat, threat_id) if valid_record_id(threat_id) else None


def threat_summary_query():
    return db.select(Threat.id, Threat.threat_type, Threat.threat_value, Threat.description,
                     Threat.severity, Threat.source, Threat.date_added).order_by(Threat.id)


@app.route("/Fatima-Bazzoun-Zeina/threats", methods=["POST"])
@require_threat_roles(ROLE_SECURITY_ADMINISTRATOR)
def create_threat():
    values, error = threat_input(request.get_json(silent=True), creating=True)
    if error:
        return jsonify({"error": error}), 400
    threat = Threat(**values)
    db.session.add(threat)
    try:
        db.session.flush()
        NotificationService.alert_record("Threat Alert", threat.id, threat.severity)
        commit_audited("THREAT_CREATED", f"Threat {threat.id} created", "Threat Intelligence")
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "A threat with this type and value already exists or conflicts with stored records"}), 409
    return jsonify({"message": "Threat indicator created successfully", "threat_id": threat.id,
                    "threat": serialize_threat(threat)}), 201


@app.route("/Fatima-Bazzoun-Zeina/threats", methods=["GET"])
@require_threat_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_SECURITY_ANALYST, ROLE_AUDITOR)
def get_threats():
    threats = db.session.execute(threat_summary_query())
    return jsonify([serialize_threat(threat) for threat in threats]), 200


@app.route("/Fatima-Bazzoun-Zeina/threats/search", methods=["GET"])
@require_threat_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_SECURITY_ANALYST)
def search_threats():
    # The Service 4-specific Auditor matrix lists only GET-all and GET-specific.
    allowed = {"threat_type", "threat_value", "severity", "source"}
    if set(request.args) - allowed:
        return jsonify({"error": "Unsupported threat search filters"}), 400
    statement = threat_summary_query()
    for field in request.args:
        if len(request.args.getlist(field)) != 1:
            return jsonify({"error": f"Repeated search filter: {field}"}), 400
        value, error = incident_text(request.args[field], field, 2048 if field == "threat_value" else 200)
        if error:
            return jsonify({"error": error}), 400
        if field in ("threat_type", "severity"):
            choices = THREAT_TYPES if field == "threat_type" else THREAT_SEVERITIES
            value, error = normalize_asset_choice(value, choices, field)
            if error:
                return jsonify({"error": error}), 400
            statement = statement.where(getattr(Threat, field) == value)
        else:
            statement = statement.where(getattr(Threat, field).icontains(value, autoescape=True))
    return jsonify([serialize_threat(threat) for threat in db.session.execute(statement)]), 200


@app.route("/Fatima-Bazzoun-Zeina/threats/<int:threat_id>", methods=["GET"])
@require_threat_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_SECURITY_ANALYST, ROLE_AUDITOR)
def get_threat(threat_id):
    threat = find_threat(threat_id)
    if threat is None:
        return jsonify({"error": "Threat not found"}), 404
    return jsonify(serialize_threat(threat)), 200


@app.route("/Fatima-Bazzoun-Zeina/threats/<int:threat_id>", methods=["PUT"])
@require_threat_roles(ROLE_SECURITY_ADMINISTRATOR)
def update_threat(threat_id):
    threat = find_threat(threat_id)
    if threat is None:
        return jsonify({"error": "Threat not found"}), 404
    values, error = threat_input(request.get_json(silent=True), creating=False)
    if error:
        return jsonify({"error": error}), 400
    if all(getattr(threat, field) == value for field, value in values.items()):
        return jsonify({"error": "No threat changes supplied"}), 400
    for field, value in values.items():
        setattr(threat, field, value)
    try:
        NotificationService.alert_record("Threat Alert", threat.id, threat.severity)
        commit_audited("THREAT_UPDATED", f"Threat {threat.id} updated", "Threat Intelligence")
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Threat update conflicts with stored records"}), 409
    return jsonify({"message": "Threat indicator updated successfully", "threat_id": threat.id,
                    "threat": serialize_threat(threat)}), 200


@app.route("/Fatima-Bazzoun-Zeina/threats/<int:threat_id>", methods=["DELETE"])
@require_threat_roles(ROLE_SECURITY_ADMINISTRATOR)
def delete_threat(threat_id):
    threat = find_threat(threat_id)
    if threat is None:
        return jsonify({"error": "Threat not found"}), 404
    db.session.delete(threat)
    try:
        commit_audited("THREAT_DELETED", f"Threat {threat_id} deleted", "Threat Intelligence")
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Threat is referenced by another record"}), 409
    return jsonify({"message": "Threat indicator deleted successfully", "threat_id": threat_id}), 200


AUDIT_SEVERITIES = ("Information", "Warning", "Error", "Critical")
AUDIT_CREATE_FIELDS = {"user_id", "action", "description", "severity", "related_service"}


def serialize_audit_log(entry):
    return {"id": entry.id, "user_id": entry.user_id, "action": entry.action,
            "description": entry.description, "timestamp": serialize_user_timestamp(entry.timestamp),
            "severity": entry.severity, "related_service": entry.related_service}


@app.route("/Fatima-Bazzoun-Zeina/logs", methods=["POST"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR)
def create_log():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or set(data) != AUDIT_CREATE_FIELDS:
        return jsonify({"error": "Exactly user_id, action, description, severity and related_service are required"}), 400
    if not valid_record_id(data["user_id"]) or db.session.get(User, data["user_id"]) is None:
        return jsonify({"error": "user_id must reference an existing user"}), 400
    values = {"user_id": data["user_id"]}
    for field in ("action", "description", "related_service"):
        values[field], error = incident_text(data[field], field, 10000 if field == "description" else 100,
                                             multiline=field == "description")
        if error:
            return jsonify({"error": error}), 400
    values["severity"], error = normalize_asset_choice(data["severity"], AUDIT_SEVERITIES, "severity")
    if error:
        return jsonify({"error": error}), 400
    entry = AuditLog(**values)
    db.session.add(entry)
    try:
        db.session.flush()
        if entry.severity != "Information":
            NotificationService.security_team("Security Alert", "Security event recorded",
                f"Security log {entry.id} requires review.",
                {"Warning": "Medium", "Error": "High", "Critical": "Critical"}[entry.severity], administrators_only=True)
        commit_audited("AUDIT_LOG_CREATED", f"Administrator created log {entry.id}", "Security Audit Logging")
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Log conflicts with current User records"}), 409
    return jsonify({"message": "Security log created successfully", "log_id": entry.id,
                    "log": serialize_audit_log(entry)}), 201


@app.route("/Fatima-Bazzoun-Zeina/logs", methods=["GET"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_AUDITOR)
def get_logs():
    statement = db.select(AuditLog.id, AuditLog.user_id, AuditLog.action, AuditLog.description,
                          AuditLog.timestamp, AuditLog.severity, AuditLog.related_service)
    entries = db.session.execute(statement.order_by(AuditLog.timestamp, AuditLog.id))
    return jsonify([serialize_audit_log(entry) for entry in entries]), 200


@app.route("/Fatima-Bazzoun-Zeina/logs/search", methods=["GET"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_AUDITOR, ROLE_SECURITY_ANALYST)
def search_logs():
    allowed = {"user_id", "date", "action", "severity", "related_service"}
    if set(request.args) - allowed:
        return jsonify({"error": "Unsupported security log search filters"}), 400
    statement = db.select(AuditLog).order_by(AuditLog.timestamp, AuditLog.id)
    for field in request.args:
        if len(request.args.getlist(field)) != 1:
            return jsonify({"error": f"Repeated search filter: {field}"}), 400
        value, error = incident_text(request.args[field], field, 100)
        if error:
            return jsonify({"error": error}), 400
        if field == "user_id":
            if not re.fullmatch(r"[1-9][0-9]{0,18}", value) or not valid_record_id(int(value)):
                return jsonify({"error": "user_id must be a positive integer"}), 400
            statement = statement.where(AuditLog.user_id == int(value))
        elif field == "date":
            try:
                if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
                    raise ValueError
                datetime.strptime(value, "%Y-%m-%d")
            except ValueError:
                return jsonify({"error": "date must be a valid UTC calendar date (YYYY-MM-DD)"}), 400
            statement = statement.where(func.date(AuditLog.timestamp) == value)
        elif field == "severity":
            value, error = normalize_asset_choice(value, AUDIT_SEVERITIES, "severity")
            if error:
                return jsonify({"error": error}), 400
            statement = statement.where(AuditLog.severity == value)
        else:
            statement = statement.where(getattr(AuditLog, field).icontains(value, autoescape=True))
    return jsonify([serialize_audit_log(entry) for entry in db.session.execute(statement).scalars()]), 200


@app.route("/Fatima-Bazzoun-Zeina/logs/user/<int:user_id>", methods=["GET"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_AUDITOR)
def get_logs_by_user(user_id):
    if not valid_record_id(user_id) or db.session.get(User, user_id) is None:
        return jsonify({"error": "User not found"}), 404
    entries = db.session.execute(db.select(AuditLog).where(AuditLog.user_id == user_id)
                                 .order_by(AuditLog.timestamp, AuditLog.id)).scalars()
    return jsonify([serialize_audit_log(entry) for entry in entries]), 200


@app.route("/Fatima-Bazzoun-Zeina/logs/<int:log_id>", methods=["GET"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_AUDITOR, ROLE_SECURITY_ANALYST)
def get_log(log_id):
    entry = db.session.get(AuditLog, log_id) if valid_record_id(log_id) else None
    if entry is None:
        return jsonify({"error": "Security log not found"}), 404
    return jsonify(serialize_audit_log(entry)), 200


@app.route("/Fatima-Bazzoun-Zeina/logs/<int:log_id>", methods=["DELETE"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR)
def delete_log(log_id):
    entry = db.session.get(AuditLog, log_id) if valid_record_id(log_id) else None
    if entry is None:
        return jsonify({"error": "Security log not found"}), 404
    db.session.delete(entry)
    try:
        commit_audited("AUDIT_LOG_DELETED", f"Administrator deleted log {log_id}", "Security Audit Logging")
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Security log is referenced by another record"}), 409
    return jsonify({"message": "Security log deleted successfully", "log_id": log_id}), 200


VULNERABILITY_STATUSES = ("Open", "Under Investigation", "In Progress", "Resolved", "Closed")
VULNERABILITY_CREATE_FIELDS = {"title", "description", "cve_identifier", "cvss_score", "severity", "asset_id", "discovery_source"}
VULNERABILITY_UPDATE_FIELDS = {"description", "severity", "status", "cvss_score", "resolved_at"}


def serialize_vulnerability(row):
    return {"id": row.id, "title": row.title, "description": row.description,
            "cve_identifier": row.cve_identifier, "cvss_score": row.cvss_score, "severity": row.severity,
            "asset_id": row.asset_id, "discovery_source": row.discovery_source, "status": row.status,
            "created_at": serialize_user_timestamp(row.created_at), "resolved_at": serialize_user_timestamp(row.resolved_at)}


def normalize_cve(value):
    if (not isinstance(value, str) or contains_control_characters(value)
            or re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", value.strip().upper()) is None):
        return None, "Invalid cve_identifier; expected CVE-YYYY followed by 4 to 19 digits"
    return value.strip().upper(), None


def vulnerability_input(data, *, creating):
    allowed = VULNERABILITY_CREATE_FIELDS if creating else VULNERABILITY_UPDATE_FIELDS
    if not isinstance(data, dict) or not data:
        return None, "Non-empty JSON object required"
    if set(data) - allowed:
        return None, "Unsupported or read-only vulnerability fields"
    if creating and allowed - set(data):
        return None, "Missing required fields: " + ", ".join(sorted(allowed - set(data)))
    values = {}
    for field, value in data.items():
        error = None
        if field in ("title", "description", "discovery_source"):
            values[field], error = incident_text(value, field, 10000 if field == "description" else 200,
                                                 multiline=field == "description")
        elif field == "cve_identifier":
            values[field], error = normalize_cve(value)
        elif field == "cvss_score":
            if type(value) not in (int, float) or not 0 <= value <= 10 or not math.isfinite(value):
                return None, "cvss_score must be a finite JSON number from 0 to 10"
            values[field] = float(value)
        elif field == "severity":
            values[field], error = normalize_asset_choice(value, THREAT_SEVERITIES, field)
        elif field == "status":
            values[field], error = normalize_asset_choice(value, VULNERABILITY_STATUSES, field)
        elif field == "asset_id":
            if not valid_record_id(value) or db.session.get(Asset, value) is None:
                return None, "asset_id must reference an existing affected asset"
            values[field] = value
        elif field == "resolved_at":
            # Bounds and lifecycle depend on the existing row, checked below.
            values[field] = value
        if error:
            return None, error
    return values, None


def find_vulnerability(vulnerability_id):
    return db.session.get(Vulnerability, vulnerability_id) if valid_record_id(vulnerability_id) else None


@app.route("/Fatima-Bazzoun-Zeina/vulnerabilities", methods=["POST"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR)
def create_vulnerability():
    values, error = vulnerability_input(request.get_json(silent=True), creating=True)
    if error:
        return jsonify({"error": error}), 400
    row = Vulnerability(**values, status="Open")
    db.session.add(row)
    try:
        db.session.flush()
        NotificationService.alert_record("Vulnerability Alert", row.id, row.severity)
        commit_audited("VULNERABILITY_CREATED", f"Vulnerability {row.id} created for asset {row.asset_id}", "Vulnerability Management")
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Vulnerability conflicts with current Asset records"}), 409
    return jsonify({"message": "Vulnerability created successfully", "vulnerability_id": row.id,
                    "vulnerability": serialize_vulnerability(row)}), 201


@app.route("/Fatima-Bazzoun-Zeina/vulnerabilities", methods=["GET"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_SECURITY_ANALYST, ROLE_AUDITOR)
def get_vulnerabilities():
    rows = db.session.execute(db.select(Vulnerability).order_by(Vulnerability.id)).scalars()
    return jsonify([serialize_vulnerability(row) for row in rows]), 200


@app.route("/Fatima-Bazzoun-Zeina/vulnerabilities/search", methods=["GET"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_SECURITY_ANALYST, ROLE_AUDITOR)
def search_vulnerabilities():
    allowed = {"cve_identifier", "severity", "asset_id", "status"}
    if set(request.args) - allowed:
        return jsonify({"error": "Unsupported vulnerability search filters"}), 400
    statement = db.select(Vulnerability).order_by(Vulnerability.id)
    for field in request.args:
        if len(request.args.getlist(field)) != 1:
            return jsonify({"error": f"Repeated search filter: {field}"}), 400
        value = request.args[field]
        if field == "cve_identifier":
            value, error = normalize_cve(value)
        elif field in ("severity", "status"):
            value, error = normalize_asset_choice(value, THREAT_SEVERITIES if field == "severity" else VULNERABILITY_STATUSES, field)
        else:
            if re.fullmatch(r"[1-9][0-9]{0,18}", value) is None or not valid_record_id(int(value)):
                return jsonify({"error": "asset_id must be a positive integer"}), 400
            value, error = int(value), None
        if error:
            return jsonify({"error": error}), 400
        statement = statement.where(getattr(Vulnerability, field) == value)
    return jsonify([serialize_vulnerability(row) for row in db.session.execute(statement).scalars()]), 200


@app.route("/Fatima-Bazzoun-Zeina/vulnerabilities/<int:vulnerability_id>", methods=["GET"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_SECURITY_ANALYST, ROLE_AUDITOR)
def get_vulnerability(vulnerability_id):
    row = find_vulnerability(vulnerability_id)
    if row is None:
        return jsonify({"error": "Vulnerability not found"}), 404
    return jsonify(serialize_vulnerability(row)), 200


@app.route("/Fatima-Bazzoun-Zeina/vulnerabilities/<int:vulnerability_id>", methods=["PUT"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_SECURITY_ANALYST)
def update_vulnerability(vulnerability_id):
    row = find_vulnerability(vulnerability_id)
    if row is None:
        return jsonify({"error": "Vulnerability not found"}), 404
    values, error = vulnerability_input(request.get_json(silent=True), creating=False)
    if error:
        return jsonify({"error": error}), 400
    previous, target = row.status, values.get("status", row.status)
    if "status" in values:
        index = VULNERABILITY_STATUSES.index(previous)
        if index == 4 or target != VULNERABILITY_STATUSES[index + 1]:
            return jsonify({"error": "Invalid transition; required lifecycle: Open -> Under Investigation -> In Progress -> Resolved -> Closed"}), 409
    if "resolved_at" in values:
        try:
            raw = values["resolved_at"]
            if not isinstance(raw, str) or len(raw) > 64 or contains_control_characters(raw) or "T" not in raw:
                raise ValueError
            date = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            created = row.created_at.replace(tzinfo=timezone.utc) if row.created_at.tzinfo is None else row.created_at
            if date.tzinfo is None or target not in ("Resolved", "Closed") or not created <= date <= datetime.now(timezone.utc):
                raise ValueError
            values["resolved_at"] = date.astimezone(timezone.utc)
        except (ValueError, OverflowError):
            return jsonify({"error": "resolved_at requires Resolved/Closed status and an ISO timestamp with timezone between creation and now"}), 400
    elif target == "Resolved" and previous != "Resolved":
        values["resolved_at"] = datetime.now(timezone.utc)
    if all((serialize_user_timestamp(getattr(row, field)) == serialize_user_timestamp(value)
            if field == "resolved_at" else getattr(row, field) == value) for field, value in values.items()):
        return jsonify({"error": "No vulnerability changes supplied"}), 400
    try:
        result = db.session.execute(db.update(Vulnerability).where(Vulnerability.id == row.id, Vulnerability.status == previous)
                                    .values(**values), execution_options={"synchronize_session": False})
        if result.rowcount != 1:
            db.session.rollback()
            return jsonify({"error": "Vulnerability state changed; retrieve it and retry"}), 409
        NotificationService.alert_record("Vulnerability Alert", row.id, values.get("severity", row.severity))
        commit_audited("VULNERABILITY_UPDATED", f"Vulnerability {row.id} updated ({previous} -> {target})", "Vulnerability Management")
        db.session.refresh(row)
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Vulnerability update conflicts with stored records"}), 409
    return jsonify({"message": "Vulnerability updated successfully", "vulnerability_id": row.id,
                    "vulnerability": serialize_vulnerability(row)}), 200


@app.route("/Fatima-Bazzoun-Zeina/vulnerabilities/<int:vulnerability_id>", methods=["DELETE"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR)
def delete_vulnerability(vulnerability_id):
    row = find_vulnerability(vulnerability_id)
    if row is None:
        return jsonify({"error": "Vulnerability not found"}), 404
    db.session.delete(row)
    try:
        commit_audited("VULNERABILITY_DELETED", f"Vulnerability {vulnerability_id} deleted", "Vulnerability Management")
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Vulnerability is referenced by another record"}), 409
    return jsonify({"message": "Vulnerability deleted successfully", "vulnerability_id": vulnerability_id}), 200


NOTIFICATION_TYPES = ("Incident Assignment", "Security Alert", "System Notification", "Threat Alert", "Vulnerability Alert")
NOTIFICATION_STATUSES = ("Unread", "Read")
NOTIFICATION_FIELDS = {"user_id", "title", "message", "notification_type", "severity"}


class NotificationUnavailable(Exception):
    pass


class NotificationService:
    """Queue in-app deliveries in the source mutation's existing transaction."""
    @staticmethod
    def enqueue(user_id, title, message, notification_type, severity):
        try:
            with db.session.no_autoflush:
                result = db.session.execute(Notification.__table__.insert().values(
                    user_id=user_id, title=title, message=message, notification_type=notification_type,
                    severity=severity, status="Unread", created_at=datetime.now(timezone.utc)))
                return result.inserted_primary_key[0]
        except SQLAlchemyError as error:
            db.session.rollback()
            raise NotificationUnavailable from error

    @staticmethod
    def security_team(notification_type, title, message, severity, *, administrators_only=False):
        roles = (ROLE_SECURITY_ADMINISTRATOR,) if administrators_only else (ROLE_SECURITY_ADMINISTRATOR, ROLE_SECURITY_ANALYST)
        with db.session.no_autoflush:
            ids = db.session.execute(db.select(User.id).where(User.role.in_(roles), User.account_status == "Active")).scalars().all()
        for user_id in ids:
            NotificationService.enqueue(user_id, title, message, notification_type, severity)

    @staticmethod
    def alert_record(notification_type, record_id, severity):
        if severity in ("High", "Critical"):
            NotificationService.security_team(notification_type, notification_type,
                f"{notification_type.removesuffix(' Alert')} record {record_id} requires review.", severity)


@app.errorhandler(NotificationUnavailable)
def notification_unavailable(_error):
    db.session.rollback()
    app.logger.error("Required notification persistence failed; transaction rolled back")
    return jsonify({"error": "Notification storage unavailable; operation was not completed"}), 503


def serialize_notification(row):
    return {"id": row.id, "user_id": row.user_id, "title": row.title, "message": row.message,
            "notification_type": row.notification_type, "severity": row.severity, "status": row.status,
            "created_at": serialize_user_timestamp(row.created_at), "read_at": serialize_user_timestamp(row.read_at)}


def notification_summary_query():
    return db.select(Notification.id, Notification.user_id, Notification.title, Notification.message,
                     Notification.notification_type, Notification.severity, Notification.status,
                     Notification.created_at, Notification.read_at).order_by(Notification.created_at, Notification.id)


def notification_access(notification_id):
    row = db.session.get(Notification, notification_id) if valid_record_id(notification_id) else None
    if row is None:
        return None, (jsonify({"error": "Notification not found"}), 404)
    actor = db.session.get(User, int(get_jwt_identity()))
    if actor.role in (ROLE_SECURITY_ANALYST, ROLE_REGULAR_EMPLOYEE) and row.user_id != actor.id:
        return None, (jsonify({"error": "Forbidden: only your own notifications are accessible"}), 403)
    return row, None


@app.route("/Fatima-Bazzoun-Zeina/notifications", methods=["POST"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR)
def create_notification():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or set(data) != NOTIFICATION_FIELDS:
        return jsonify({"error": "Exactly user_id, title, message, notification_type and severity are required"}), 400
    if not valid_record_id(data["user_id"]) or db.session.get(User, data["user_id"]) is None:
        return jsonify({"error": "user_id must reference an existing recipient"}), 400
    values = {"user_id": data["user_id"]}
    for field in ("title", "message", "notification_type", "severity"):
        if field in ("title", "message"):
            value, error = incident_text(data[field], field, 10000 if field == "message" else 200, multiline=field == "message")
        else:
            value, error = normalize_asset_choice(data[field], NOTIFICATION_TYPES if field == "notification_type" else THREAT_SEVERITIES, field)
        if error:
            return jsonify({"error": error}), 400
        values[field] = value
    notification_id = NotificationService.enqueue(**values)
    try:
        commit_audited("NOTIFICATION_CREATED", f"Notification {notification_id} created for user {values['user_id']}", "Notification Management")
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Notification conflicts with recipient records"}), 409
    return jsonify({"message": "Notification created successfully", "notification_id": notification_id,
                    "notification": serialize_notification(db.session.get(Notification, notification_id))}), 201


@app.route("/Fatima-Bazzoun-Zeina/notifications/user/<int:user_id>", methods=["GET"])
@require_user_roles(*USER_ROLES)
def get_user_notifications(user_id):
    actor = db.session.get(User, int(get_jwt_identity()))
    if actor.role in (ROLE_SECURITY_ANALYST, ROLE_REGULAR_EMPLOYEE) and actor.id != user_id:
        return jsonify({"error": "Forbidden: only your own notifications are accessible"}), 403
    if not valid_record_id(user_id) or db.session.get(User, user_id) is None:
        return jsonify({"error": "Recipient user not found"}), 404
    rows = db.session.execute(notification_summary_query().where(Notification.user_id == user_id))
    return jsonify([serialize_notification(row) for row in rows]), 200


@app.route("/Fatima-Bazzoun-Zeina/notifications/search", methods=["GET"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_SECURITY_ANALYST, ROLE_AUDITOR)
def search_notifications():
    if set(request.args) - {"user_id", "notification_type", "severity", "status"}:
        return jsonify({"error": "Unsupported notification search filters"}), 400
    actor = db.session.get(User, int(get_jwt_identity()))
    statement = notification_summary_query()
    if actor.role == ROLE_SECURITY_ANALYST:
        statement = statement.where(Notification.user_id == actor.id)
    for field in request.args:
        if len(request.args.getlist(field)) != 1:
            return jsonify({"error": f"Repeated search filter: {field}"}), 400
        value = request.args[field]
        if field == "user_id":
            if re.fullmatch(r"[1-9][0-9]{0,18}", value) is None or not valid_record_id(int(value)):
                return jsonify({"error": "user_id must be a positive integer"}), 400
            value, error = int(value), None
            if actor.role == ROLE_SECURITY_ANALYST and value != actor.id:
                return jsonify({"error": "Forbidden: search only your own notifications"}), 403
        else:
            value, error = normalize_asset_choice(value, {"notification_type": NOTIFICATION_TYPES, "severity": THREAT_SEVERITIES,
                                                         "status": NOTIFICATION_STATUSES}[field], field)
        if error:
            return jsonify({"error": error}), 400
        statement = statement.where(getattr(Notification, field) == value)
    return jsonify([serialize_notification(row) for row in db.session.execute(statement)]), 200


@app.route("/Fatima-Bazzoun-Zeina/notifications/<int:notification_id>", methods=["GET"])
@require_user_roles(*USER_ROLES)
def get_notification(notification_id):
    row, error = notification_access(notification_id)
    return error if error is not None else (jsonify(serialize_notification(row)), 200)


@app.route("/Fatima-Bazzoun-Zeina/notifications/<int:notification_id>/read", methods=["PUT"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_SECURITY_ANALYST, ROLE_REGULAR_EMPLOYEE)
def mark_notification_read(notification_id):
    row, error = notification_access(notification_id)
    if error is not None:
        return error
    if request.get_data() or request.args:
        return jsonify({"error": "Mark-read does not accept a body or query parameters"}), 400
    if row.status == "Unread":
        try:
            result = db.session.execute(db.update(Notification).where(Notification.id == row.id, Notification.status == "Unread")
                .values(status="Read", read_at=datetime.now(timezone.utc)), execution_options={"synchronize_session": False})
            if result.rowcount == 1:
                commit_audited("NOTIFICATION_READ", f"Notification {row.id} marked read", "Notification Management")
            else:
                db.session.rollback()
            db.session.refresh(row)
        except IntegrityError:
            db.session.rollback()
            return jsonify({"error": "Notification read update conflicts with stored records"}), 409
    return jsonify({"message": "Notification marked as read", "notification_id": row.id,
                    "notification": serialize_notification(row)}), 200


@app.route("/Fatima-Bazzoun-Zeina/notifications/<int:notification_id>", methods=["DELETE"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR)
def delete_notification(notification_id):
    row, error = notification_access(notification_id)
    if error is not None:
        return error
    db.session.delete(row)
    try:
        commit_audited("NOTIFICATION_DELETED", f"Notification {notification_id} deleted", "Notification Management")
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Notification is referenced by another record"}), 409
    return jsonify({"message": "Notification deleted successfully", "notification_id": notification_id}), 200


ACTION_STATUSES = ("Pending", "In Progress", "Completed")
PLAYBOOK_FIELDS = {"name", "description", "incident_category", "severity"}
ACTION_UPDATE_FIELDS = {"status", "assigned_user_id", "completed_at"}


def serialize_response_action(row):
    return {"id": row.id, "playbook_id": row.playbook_id, "action_description": row.action_description,
            "step_number": row.step_number, "status": row.status, "assigned_user_id": row.assigned_user_id,
            "created_at": serialize_user_timestamp(row.created_at), "completed_at": serialize_user_timestamp(row.completed_at)}


def serialize_playbook(row, *, with_history=False):
    result = {"id": row.id, "name": row.name, "description": row.description, "incident_category": row.incident_category,
              "severity": row.severity, "created_by": row.created_by, "created_at": serialize_user_timestamp(row.created_at),
              "actions": [serialize_response_action(action) for action in row.actions]}
    if with_history:
        rows = db.session.execute(db.select(ActionExecutionHistory).where(ActionExecutionHistory.playbook_id == row.id)
                                  .order_by(ActionExecutionHistory.id)).scalars()
        result["action_history"] = [{"id": h.id, "action_id": h.action_id, "playbook_id": h.playbook_id, "event": h.event,
            "user_id": h.user_id, "timestamp": serialize_user_timestamp(h.timestamp), "changes": json.loads(h.changes)} for h in rows]
    return result


class ExecutionHistoryUnavailable(Exception):
    pass


class ResponsePlaybookService:
    @staticmethod
    def lock(playbook_id):
        if not valid_record_id(playbook_id):
            return None
        # Acquire the SQLite writer lock before checking ordering/state. This
        # leaves the PK unchanged and serializes add/update/delete API writers.
        result = db.session.execute(db.update(Playbook).where(Playbook.id == playbook_id).values(id=Playbook.id),
                                    execution_options={"synchronize_session": False})
        return db.session.get(Playbook, playbook_id) if result.rowcount == 1 else None

    @staticmethod
    def snapshot(row):
        snapshot = serialize_response_action(row)
        assignee = db.session.get(User, row.assigned_user_id) if row.assigned_user_id else None
        snapshot["assigned_username"] = assignee.username if assignee else None
        return snapshot

    @staticmethod
    def record(playbook, row, action, before=None):
        changes = {"playbook": {"id": playbook.id, "name": playbook.name,
                    "incident_category": playbook.incident_category, "severity": playbook.severity},
                   "before": before, "after": None if action == "DELETED" else ResponsePlaybookService.snapshot(row)}
        try:
            with db.session.no_autoflush:
                db.session.execute(ActionExecutionHistory.__table__.insert().values(action_id=row.id, playbook_id=playbook.id,
                    event=action, user_id=int(get_jwt_identity()), timestamp=datetime.now(timezone.utc),
                    changes=json.dumps(changes, ensure_ascii=False, sort_keys=True)))
        except SQLAlchemyError as error:
            db.session.rollback()
            raise ExecutionHistoryUnavailable from error


@app.errorhandler(ExecutionHistoryUnavailable)
def execution_history_unavailable(_error):
    db.session.rollback()
    app.logger.error("Required action-history persistence failed; transaction rolled back")
    return jsonify({"error": "Action execution history unavailable; operation was not completed"}), 503


@app.route("/Fatima-Bazzoun-Zeina/playbooks", methods=["POST"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR)
def create_playbook():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or set(data) != PLAYBOOK_FIELDS:
        return jsonify({"error": "Exactly name, description, incident_category and severity are required"}), 400
    values = {}
    for field in PLAYBOOK_FIELDS:
        if field == "severity":
            values[field], error = normalize_asset_choice(data[field], THREAT_SEVERITIES, field)
        else:
            values[field], error = incident_text(data[field], field, {"name": 200, "incident_category": 100, "description": 10000}[field], multiline=field == "description")
        if error:
            return jsonify({"error": error}), 400
    row = Playbook(**values, created_by=int(get_jwt_identity()))
    db.session.add(row)
    try:
        db.session.flush()
        commit_audited("PLAYBOOK_CREATED", f"Playbook {row.id} created", "Security Playbooks and Response Automation")
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Playbook conflicts with current User records"}), 409
    return jsonify({"message": "Playbook created successfully", "playbook_id": row.id, "playbook": serialize_playbook(row)}), 201


@app.route("/Fatima-Bazzoun-Zeina/playbooks", methods=["GET"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_SECURITY_ANALYST, ROLE_AUDITOR)
def get_playbooks():
    rows = db.session.execute(db.select(Playbook).order_by(Playbook.id)).scalars()
    return jsonify([serialize_playbook(row) for row in rows]), 200


@app.route("/Fatima-Bazzoun-Zeina/playbooks/<int:playbook_id>", methods=["GET"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_SECURITY_ANALYST, ROLE_AUDITOR)
def get_playbook(playbook_id):
    row = db.session.get(Playbook, playbook_id) if valid_record_id(playbook_id) else None
    if row is None:
        return jsonify({"error": "Playbook not found"}), 404
    return jsonify(serialize_playbook(row, with_history=True)), 200


@app.route("/Fatima-Bazzoun-Zeina/playbooks/<int:playbook_id>/actions", methods=["POST"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_SECURITY_ANALYST)
def add_response_action(playbook_id):
    playbook = ResponsePlaybookService.lock(playbook_id)
    if playbook is None:
        return jsonify({"error": "Playbook not found"}), 404
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or set(data) != {"action_description", "step_number"}:
        return jsonify({"error": "Exactly action_description and step_number are required"}), 400
    description, error = incident_text(data["action_description"], "action_description", 10000, multiline=True)
    if error or not valid_record_id(data["step_number"]):
        return jsonify({"error": error or "step_number must be a positive JSON integer"}), 400
    started = db.session.execute(db.select(func.max(ResponseAction.step_number)).where(
        ResponseAction.playbook_id == playbook.id, ResponseAction.status != "Pending")).scalar_one()
    if started is not None and data["step_number"] <= started:
        return jsonify({"error": "Cannot insert an earlier step before an already started action"}), 409
    row = ResponseAction(playbook_id=playbook.id, action_description=description, step_number=data["step_number"], status="Pending")
    db.session.add(row)
    try:
        db.session.flush()
        ResponsePlaybookService.record(playbook, row, "CREATED")
        commit_audited("RESPONSE_ACTION_CREATED", f"Action {row.id} added to playbook {playbook.id}", "Security Playbooks and Response Automation")
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Step number already exists in this playbook or conflicts with stored records"}), 409
    return jsonify({"message": "Response action added successfully", "action_id": row.id, "action": serialize_response_action(row)}), 201


@app.route("/Fatima-Bazzoun-Zeina/actions/<int:action_id>/status", methods=["PUT"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_SECURITY_ANALYST)
def update_response_action(action_id):
    initial = db.session.get(ResponseAction, action_id) if valid_record_id(action_id) else None
    if initial is None or ResponsePlaybookService.lock(initial.playbook_id) is None:
        return jsonify({"error": "Response action not found"}), 404
    db.session.refresh(initial)
    row = initial
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data or set(data) - ACTION_UPDATE_FIELDS:
        return jsonify({"error": "Supply permitted fields: status, assigned_user_id, completed_at"}), 400
    before = ResponsePlaybookService.snapshot(row)
    values = {}
    target = row.status
    if "status" in data:
        target, error = normalize_asset_choice(data["status"], ACTION_STATUSES, "status")
        if error:
            return jsonify({"error": error}), 400
        index = ACTION_STATUSES.index(row.status)
        if index == 2 or target != ACTION_STATUSES[index + 1]:
            return jsonify({"error": "Invalid transition; required lifecycle: Pending -> In Progress -> Completed"}), 409
        values["status"] = target
    assigned_id = data.get("assigned_user_id", row.assigned_user_id)
    if assigned_id is not None:
        assignee = db.session.get(User, assigned_id) if valid_record_id(assigned_id) else None
        if assignee is None or assignee.account_status != "Active" or assignee.role not in (ROLE_SECURITY_ADMINISTRATOR, ROLE_SECURITY_ANALYST):
            return jsonify({"error": "Assigned user must be an existing Active Administrator or Analyst"}), 400
    elif target != "Pending":
        return jsonify({"error": "An assigned staff user is required before starting an action"}), 400
    if "assigned_user_id" in data:
        values["assigned_user_id"] = assigned_id
    if target == "In Progress" and row.status == "Pending":
        unfinished = db.session.execute(db.select(ResponseAction.id).where(ResponseAction.playbook_id == row.playbook_id,
            ResponseAction.step_number < row.step_number, ResponseAction.status != "Completed").limit(1)).first()
        if unfinished:
            return jsonify({"error": "Complete all lower-numbered actions before starting this step"}), 409
    if "completed_at" in data:
        try:
            raw = data["completed_at"]
            if not isinstance(raw, str) or len(raw) > 64 or contains_control_characters(raw) or "T" not in raw:
                raise ValueError
            date = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            created = row.created_at.replace(tzinfo=timezone.utc) if row.created_at.tzinfo is None else row.created_at
            if date.tzinfo is None or target != "Completed" or not created <= date <= datetime.now(timezone.utc):
                raise ValueError
            values["completed_at"] = date.astimezone(timezone.utc)
        except (ValueError, OverflowError):
            return jsonify({"error": "completed_at requires Completed status and an ISO timestamp with timezone between action creation and now"}), 400
    elif target == "Completed" and row.status != "Completed":
        values["completed_at"] = datetime.now(timezone.utc)
    if all((serialize_user_timestamp(getattr(row, key)) == serialize_user_timestamp(value) if key == "completed_at"
            else getattr(row, key) == value) for key, value in values.items()):
        return jsonify({"error": "No response action changes supplied"}), 400
    old_assigned_id = row.assigned_user_id
    try:
        for field, value in values.items():
            setattr(row, field, value)
        db.session.flush()
        ResponsePlaybookService.record(row.playbook, row, "UPDATED", before)
        if assigned_id is not None and assigned_id != old_assigned_id:
            NotificationService.enqueue(assigned_id, "Response action assigned", f"Action {row.id} in playbook {row.playbook_id} was assigned to you.",
                                        "System Notification", row.playbook.severity)
        commit_audited("RESPONSE_ACTION_UPDATED", f"Action {row.id} updated in playbook {row.playbook_id}", "Security Playbooks and Response Automation")
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Response action update conflicts with stored records"}), 409
    return jsonify({"message": "Response action updated successfully", "action_id": row.id, "action": serialize_response_action(row)}), 200


@app.route("/Fatima-Bazzoun-Zeina/playbooks/<int:playbook_id>", methods=["DELETE"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR)
def delete_playbook(playbook_id):
    row = ResponsePlaybookService.lock(playbook_id)
    if row is None:
        return jsonify({"error": "Playbook not found"}), 404
    try:
        for action in row.actions:
            ResponsePlaybookService.record(row, action, "DELETED", ResponsePlaybookService.snapshot(action))
        db.session.execute(db.delete(ResponseAction).where(ResponseAction.playbook_id == row.id), execution_options={"synchronize_session": False})
        db.session.execute(db.delete(Playbook).where(Playbook.id == row.id), execution_options={"synchronize_session": False})
        commit_audited("PLAYBOOK_DELETED", f"Playbook {playbook_id} deleted; execution history retained", "Security Playbooks and Response Automation")
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Playbook/action is referenced by another record; nothing was deleted"}), 409
    return jsonify({"message": "Playbook deleted successfully; execution history retained", "playbook_id": playbook_id}), 200


def generate_security_report(kind):
    if request.args or request.get_data():
        return jsonify({"error": "Report APIs do not accept query parameters or request bodies"}), 400
    try:
        client = ReportAPIClient(app.config["REPORT_SERVICE_URLS"], request.headers["Authorization"])
        return jsonify(SecurityReportsService(client).generate(kind)), 200
    except ReportSourceError as error:
        return jsonify({"error": str(error), "source": error.source}), error.status


@app.route("/Fatima-Bazzoun-Zeina/reports/summary", methods=["GET"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_AUDITOR)
def security_summary_report():
    return generate_security_report("summary")


@app.route("/Fatima-Bazzoun-Zeina/reports/incidents", methods=["GET"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_AUDITOR)
def incident_report():
    return generate_security_report("incidents")


@app.route("/Fatima-Bazzoun-Zeina/reports/assets", methods=["GET"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_AUDITOR)
def asset_report():
    return generate_security_report("assets")


@app.route("/Fatima-Bazzoun-Zeina/reports/threats", methods=["GET"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_AUDITOR)
def threat_report():
    return generate_security_report("threats")


@app.route("/Fatima-Bazzoun-Zeina/reports/vulnerabilities", methods=["GET"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_AUDITOR)
def vulnerability_report():
    return generate_security_report("vulnerabilities")


@app.route("/Fatima-Bazzoun-Zeina/reports/activity", methods=["GET"])
@require_user_roles(ROLE_SECURITY_ADMINISTRATOR, ROLE_AUDITOR)
def activity_report():
    return generate_security_report("activity")


# Start database and server
if __name__ == "__main__":
    with app.app_context():
        db.create_all()

    app.run(debug=True)
