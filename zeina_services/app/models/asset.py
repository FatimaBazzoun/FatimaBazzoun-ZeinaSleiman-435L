"""
Assets table - Service 2 (Asset Management).
Author: Zeina Sleiman
"""
from app.extensions import db

ASSET_TYPES = ("Server", "Workstation", "Database", "Application",
               "Network Device", "Cloud Resource")
CRITICALITY_LEVELS = ("Low", "Medium", "High", "Critical")
ASSET_STATUSES = ("Active", "Inactive", "Under Maintenance")


class Asset(db.Model):
    __tablename__ = "assets"

    asset_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    asset_name = db.Column(db.String(120), nullable=False)
    asset_type = db.Column(db.String(40), nullable=False)
    ip_address = db.Column(db.String(45), nullable=False)
    operating_system = db.Column(db.String(80), nullable=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.user_id"), nullable=False)
    department = db.Column(db.String(80), nullable=False)
    location = db.Column(db.String(120), nullable=True)
    criticality_level = db.Column(db.String(20), nullable=False)   # Low/Medium/High/Critical
    status = db.Column(db.String(30), nullable=False, default="Active")

    owner = db.relationship("User", back_populates="owned_assets", foreign_keys=[owner_id])
    incidents = db.relationship("Incident", back_populates="asset")

    def to_dict(self, include_relations=False) -> dict:
        data = {
            "asset_id": self.asset_id,
            "asset_name": self.asset_name,
            "asset_type": self.asset_type,
            "ip_address": self.ip_address,
            "operating_system": self.operating_system,
            "owner_id": self.owner_id,
            "owner_username": self.owner.username if self.owner else None,
            "department": self.department,
            "location": self.location,
            "criticality_level": self.criticality_level,
            "status": self.status,
        }
        if include_relations:
            data["related_incidents"] = [
                {"incident_id": i.incident_id, "title": i.title,
                 "severity": i.severity, "status": i.status}
                for i in self.incidents
            ]
        return data
