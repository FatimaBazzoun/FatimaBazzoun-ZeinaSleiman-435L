"""
Incidents and Investigation Notes tables - Service 3 (Incident Management).
Author: Zeina Sleiman
"""
from datetime import datetime, timezone

from app.extensions import db

INCIDENT_CATEGORIES = ("Malware Infection", "Unauthorized Access", "Phishing Attack",
                       "Data Leakage", "Account Compromise", "Denial of Service", "Other")
SEVERITY_LEVELS = ("Low", "Medium", "High", "Critical")
INCIDENT_STATUSES = ("Open", "Under Investigation", "Mitigated", "Resolved", "Closed")

# Allowed lifecycle: Open -> Under Investigation -> Mitigated -> Resolved -> Closed
STATUS_TRANSITIONS = {
    "Open": "Under Investigation",
    "Under Investigation": "Mitigated",
    "Mitigated": "Resolved",
    "Resolved": "Closed",
    "Closed": None,
}


class Incident(db.Model):
    __tablename__ = "incidents"

    incident_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    title = db.Column(db.String(150), nullable=False)
    description = db.Column(db.Text, nullable=False)
    category = db.Column(db.String(40), nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    reporter_id = db.Column(db.Integer, db.ForeignKey("users.user_id"), nullable=False)
    asset_id = db.Column(db.Integer, db.ForeignKey("assets.asset_id"), nullable=True)
    assigned_analyst_id = db.Column(db.Integer, db.ForeignKey("users.user_id"), nullable=True)
    status = db.Column(db.String(30), nullable=False, default="Open")
    creation_date = db.Column(db.DateTime, nullable=False,
                              default=lambda: datetime.now(timezone.utc))
    resolution_date = db.Column(db.DateTime, nullable=True)

    reporter = db.relationship("User", back_populates="reported_incidents",
                               foreign_keys=[reporter_id])
    assigned_analyst = db.relationship("User", back_populates="assigned_incidents",
                                       foreign_keys=[assigned_analyst_id])
    asset = db.relationship("Asset", back_populates="incidents")
    notes = db.relationship("InvestigationNote", back_populates="incident",
                            cascade="all, delete-orphan",
                            order_by="InvestigationNote.creation_timestamp")

    def to_dict(self, include_notes=False) -> dict:
        data = {
            "incident_id": self.incident_id,
            "title": self.title,
            "description": self.description,
            "category": self.category,
            "severity": self.severity,
            "reporter_id": self.reporter_id,
            "reporter_username": self.reporter.username if self.reporter else None,
            "asset_id": self.asset_id,
            "asset_name": self.asset.asset_name if self.asset else None,
            "assigned_analyst_id": self.assigned_analyst_id,
            "assigned_analyst_username": (self.assigned_analyst.username
                                          if self.assigned_analyst else None),
            "status": self.status,
            "creation_date": self.creation_date.isoformat() if self.creation_date else None,
            "resolution_date": self.resolution_date.isoformat() if self.resolution_date else None,
        }
        if include_notes:
            data["investigation_notes"] = [n.to_dict() for n in self.notes]
        return data


class InvestigationNote(db.Model):
    __tablename__ = "investigation_notes"

    note_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incidents.incident_id"), nullable=False)
    analyst_id = db.Column(db.Integer, db.ForeignKey("users.user_id"), nullable=False)
    note_content = db.Column(db.Text, nullable=False)
    creation_timestamp = db.Column(db.DateTime, nullable=False,
                                   default=lambda: datetime.now(timezone.utc))

    incident = db.relationship("Incident", back_populates="notes")
    analyst = db.relationship("User", back_populates="notes")

    def to_dict(self) -> dict:
        return {
            "note_id": self.note_id,
            "incident_id": self.incident_id,
            "analyst_id": self.analyst_id,
            "analyst_username": self.analyst.username if self.analyst else None,
            "note_content": self.note_content,
            "creation_timestamp": self.creation_timestamp.isoformat(),
        }


# Sprint II enhancement (Database Indexing): the analytics and list queries filter on
# these columns. SQLite makes no index for a foreign key, so without them every query
# reads the whole table. The indexes change no data and no response.
INCIDENT_INDEXES = (
    db.Index("ix_incidents_status_severity", Incident.status, Incident.severity),
    db.Index("ix_incidents_creation_date", Incident.creation_date),
    db.Index("ix_incidents_asset_id", Incident.asset_id),
)


def ensure_incident_indexes(engine):
    """Add the indexes to a database that was created before Sprint II (create_all skips old tables)."""
    for index in INCIDENT_INDEXES:
        index.create(engine, checkfirst=True)
