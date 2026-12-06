"""
Notifications table - written by Service 3 when an incident is assigned.
Author: Zeina Sleiman
The /notifications REST endpoints belong to Service 8 (teammate).
"""
from datetime import datetime, timezone

from app.extensions import db


class Notification(db.Model):
    __tablename__ = "notifications"

    notification_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.user_id"), nullable=False)
    title = db.Column(db.String(150), nullable=False)
    message = db.Column(db.Text, nullable=False)
    notification_type = db.Column(db.String(40), nullable=False)
    severity_level = db.Column(db.String(20), nullable=False, default="Medium")
    status = db.Column(db.String(10), nullable=False, default="Unread")
    creation_date = db.Column(db.DateTime, nullable=False,
                              default=lambda: datetime.now(timezone.utc))
    read_date = db.Column(db.DateTime, nullable=True)

    user = db.relationship("User", back_populates="notifications")

    def to_dict(self) -> dict:
        return {
            "notification_id": self.notification_id,
            "user_id": self.user_id,
            "title": self.title,
            "message": self.message,
            "notification_type": self.notification_type,
            "severity_level": self.severity_level,
            "status": self.status,
            "creation_date": self.creation_date.isoformat(),
            "read_date": self.read_date.isoformat() if self.read_date else None,
        }
