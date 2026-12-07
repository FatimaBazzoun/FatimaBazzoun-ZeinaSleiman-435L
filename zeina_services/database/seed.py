"""
Seed script - creates the database and inserts sample data.
Author: Zeina Sleiman

    python database/seed.py          (run from the project root)

Creates one user per role plus sample assets and incidents so every
Postman request in the collection can be executed immediately.
All seeded passwords are:  Passw0rd!
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app  # noqa: E402
from app.extensions import db  # noqa: E402
from app.models import Asset, Incident, User  # noqa: E402

PASSWORD = os.environ.get("SIRMS_SEED_PASSWORD", "Passw0rd!")  # demo accounts only

USERS = [
    ("Zeina Sleiman", "admin", "admin@sirms.local", "Security", "Security Administrator"),
    ("Alex Analyst", "analyst1", "analyst1@sirms.local", "SOC", "Security Analyst"),
    ("Amal Auditor", "auditor1", "auditor1@sirms.local", "Compliance", "Auditor"),
    ("Rami Regular", "user1", "user1@sirms.local", "Finance", "Regular User"),
    ("Sara Suspended", "suspended1", "suspended1@sirms.local", "HR", "Regular User"),
    ("Bilal Analyst", "analyst2", "analyst2@sirms.local", "SOC", "Security Analyst"),
    ("Lina Regular", "user2", "user2@sirms.local", "Marketing", "Regular User"),
]

ASSETS = [
    ("Finance DB Server", "Server", "10.0.1.10", "Ubuntu 22.04", "Finance", "Beirut DC - Rack 3", "Critical"),
    ("HR Workstation 07", "Workstation", "10.0.2.57", "Windows 11", "HR", "Floor 2", "Medium"),
    ("Payroll Application", "Application", "10.0.1.22", None, "Finance", "Cloud - EU West", "High"),
    ("Core Switch 01", "Network Device", "10.0.0.1", "Cisco IOS", "IT", "Beirut DC - Rack 1", "Critical"),
    ("Marketing Laptop", "Workstation", "10.0.3.14", "macOS 14", "Marketing", "Floor 3", "Low"),
    ("Customer Database", "Database", "10.0.1.30", "PostgreSQL on Ubuntu", "Finance", "Beirut DC - Rack 3", "Critical"),
    ("Web Portal", "Cloud Resource", "203.0.113.25", "Amazon Linux 2023", "IT", "AWS eu-central-1", "High"),
    ("HR File Server", "Server", "10.0.2.10", "Windows Server 2022", "HR", "Beirut DC - Rack 4", "Medium"),
    ("Edge Firewall", "Network Device", "10.0.0.2", "FortiOS 7", "IT", "Beirut DC - Rack 1", "Critical"),
    ("Intern Workstation", "Workstation", "10.0.3.41", "Windows 11", "Marketing", "Floor 3", "Low"),
]

INCIDENTS = [
    ("Phishing email reported by finance", "Employee received an email asking for credentials.",
     "Phishing Attack", "Medium", "user1", 3),
    ("Malware detected on HR workstation", "Antivirus flagged a trojan on HR-WS-07.",
     "Malware Infection", "High", "user1", 2),
    ("Unauthorized login to Finance DB", "Multiple successful logins from an unknown IP.",
     "Unauthorized Access", "Critical", "admin", 1),
    ("Suspicious USB on marketing laptop", "Unknown USB device connected briefly.",
     "Other", "Low", "user1", 5),
    ("Customer data posted on paste site", "Sample of customer records found on a public paste site.",
     "Data Leakage", "Critical", "user2", 6),
    ("Web portal slow under traffic flood", "Portal response time 20x normal; many requests from one ASN.",
     "Denial of Service", "High", "user2", 7),
]


def seed():
    app = create_app()
    with app.app_context():
        db.drop_all()
        db.create_all()

        users = {}
        for full_name, username, email, dept, role in USERS:
            u = User(full_name=full_name, username=username, email=email,
                     department=dept, role=role)
            u.set_password(PASSWORD)
            if username == "suspended1":
                u.account_status = "Suspended"
            db.session.add(u)
            users[username] = u
        db.session.flush()

        owner_by_dept = {"Finance": "user1", "HR": "admin", "IT": "admin",
                         "Marketing": "user2"}
        for name, atype, ip, os_, dept, loc, crit in ASSETS:
            db.session.add(Asset(asset_name=name, asset_type=atype, ip_address=ip,
                                 operating_system=os_, department=dept, location=loc,
                                 criticality_level=crit,
                                 owner_id=users[owner_by_dept[dept]].user_id))
        db.session.flush()

        for title, desc, cat, sev, reporter, asset_id in INCIDENTS:
            db.session.add(Incident(title=title, description=desc, category=cat,
                                    severity=sev, reporter_id=users[reporter].user_id,
                                    asset_id=asset_id))
        db.session.commit()

        print("Database created at:", app.config["SQLALCHEMY_DATABASE_URI"])
        print(f"Seeded {len(USERS)} users, {len(ASSETS)} assets, {len(INCIDENTS)} incidents.")
        print(f"All passwords: {PASSWORD}")
        for _, username, _, _, role in USERS:
            print(f"  {username:12s} (id {users[username].user_id}) -> {role}")


if __name__ == "__main__":
    seed()
