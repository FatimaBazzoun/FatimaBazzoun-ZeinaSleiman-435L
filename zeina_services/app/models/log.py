"""
Logs table - shared by all services for the Security Audit Logging Service.
Author: Zeina Sleiman

Services 1-3 write to this table automatically (login, failed login, user
creation/deletion, permission violations, data modifications). The REST
endpoints under /logs belong to Service 5 and are owned by the teammate
implementing that service.
"""
from datetime import datetime, timezone

from app.extensions import db

LOG_SEVERITIES = ("Information", "Warning", "Error", "Critical")


class AuditLog(db.Model):
    __tablename__ = "logs"

    log_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.user_id"), nullable=True)
    action_performed = db.Column(db.String(80), nullable=False)
    description = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.DateTime, nullable=False,
                          default=lambda: datetime.now(timezone.utc))
    severity_level = db.Column(db.String(20), nullable=False, default="Information")
    related_service = db.Column(db.String(60), nullable=False)

    user = db.relationship("User", back_populates="logs")

    def to_dict(self) -> dict:
        return {
            "log_id": self.log_id,
            "user_id": self.user_id,
            "action_performed": self.action_performed,
            "description": self.description,
            "timestamp": self.timestamp.isoformat(),
            "severity_level": self.severity_level,
            "related_service": self.related_service,
        }
