"""
Users table - Service 1 (Users and Identity Management).
Author: Zeina Sleiman
"""
from datetime import datetime, timezone

import bcrypt

from app.extensions import db

ROLES = ("Security Administrator", "Security Analyst", "Regular User", "Auditor")
ACCOUNT_STATUSES = ("Active", "Inactive", "Suspended")


class User(db.Model):
    __tablename__ = "users"

    user_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    full_name = db.Column(db.String(120), nullable=False)
    username = db.Column(db.String(60), nullable=False, unique=True, index=True)
    email = db.Column(db.String(120), nullable=False, unique=True, index=True)
    password_hash = db.Column(db.String(128), nullable=False)   # bcrypt hash, never plain text
    department = db.Column(db.String(80), nullable=False)
    role = db.Column(db.String(40), nullable=False, default="Regular User")
    account_status = db.Column(db.String(20), nullable=False, default="Active")
    created_date = db.Column(db.DateTime, nullable=False,
                             default=lambda: datetime.now(timezone.utc))
    last_login_date = db.Column(db.DateTime, nullable=True)

    # Relationships (back-references used by other services)
    owned_assets = db.relationship("Asset", back_populates="owner",
                                   foreign_keys="Asset.owner_id")
    reported_incidents = db.relationship("Incident", back_populates="reporter",
                                         foreign_keys="Incident.reporter_id")
    assigned_incidents = db.relationship("Incident", back_populates="assigned_analyst",
                                         foreign_keys="Incident.assigned_analyst_id")
    notes = db.relationship("InvestigationNote", back_populates="analyst")
    logs = db.relationship("AuditLog", back_populates="user")
    notifications = db.relationship("Notification", back_populates="user")

    # ---- password helpers -------------------------------------------------
    def set_password(self, plain_password: str) -> None:
        """Hash the password with bcrypt (salted) before storing it."""
        self.password_hash = bcrypt.hashpw(
            plain_password.encode("utf-8"), bcrypt.gensalt()
        ).decode("utf-8")

    def check_password(self, plain_password: str) -> bool:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"), self.password_hash.encode("utf-8")
        )

    def to_dict(self) -> dict:
        """Public representation - the password hash is never returned."""
        return {
            "user_id": self.user_id,
            "full_name": self.full_name,
            "username": self.username,
            "email": self.email,
            "department": self.department,
            "role": self.role,
            "account_status": self.account_status,
            "created_date": self.created_date.isoformat() if self.created_date else None,
            "last_login_date": self.last_login_date.isoformat() if self.last_login_date else None,
        }


# Sprint II optimization 1: every username/email lookup compares lower(column),
# so the plain unique indexes are not used and SQLite scans the whole table.
# These expression indexes let the same queries use an index search.
db.Index("ix_users_username_lower", db.func.lower(User.username))
db.Index("ix_users_email_lower", db.func.lower(User.email))
