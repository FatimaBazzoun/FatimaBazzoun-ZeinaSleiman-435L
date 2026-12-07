"""
Demo and test data for the Sprint II work on services 6, 7 and 9.
Author: Zeina Sleiman

Rows are added through the Sprint I models, so every database rule applies.
Run from the repository root:  python -m zeina_services.s2.seed [--scale N]
The password of the demo accounts comes from S2_SEED_PASSWORD (default: Passw0rd!).
"""
import os
import sys
from datetime import datetime, timedelta, timezone

from werkzeug.security import generate_password_hash

ACCOUNTS = (
    ("admin1", "Security Administrator"), ("analyst1", "Security Analyst"),
    ("auditor1", "Auditor"), ("employee1", "Regular Employee/User"),
)
SEVERITIES = ("Low", "Medium", "High", "Critical")
ASSET_TYPES = ("Server", "Workstation", "Database", "Application", "Network Device", "Cloud Resource")
INCIDENT_STATUSES = ("Open", "Under Investigation", "Mitigated", "Resolved", "Closed")
VULNERABILITY_STATUSES = ("Open", "Under Investigation", "In Progress", "Resolved", "Closed")
THREAT_TYPES = ("IP Address", "Domain", "File Hash", "Malware Signature", "Other Indicators")


def seed(sprint1, scale=1, password=None, password_hash=None):
    """Fill an empty database. scale=1 gives 6 assets, 12 incidents, 16 vulnerabilities, 3 playbooks."""
    db = sprint1.db
    if db.session.execute(db.select(sprint1.User.id).limit(1)).first() is not None:
        return False
    password_hash = password_hash or generate_password_hash(password or os.environ.get("S2_SEED_PASSWORD", "Passw0rd!"))
    now = datetime.now(timezone.utc)
    users = {}
    for username, role in ACCOUNTS:
        users[username] = sprint1.User(full_name=username.capitalize(), username=username,
                                       email=f"{username}@sirms.example", password_hash=password_hash,
                                       department="Security", role=role, account_status="Active")
        db.session.add(users[username])
    db.session.flush()

    assets = []
    for number in range(6 * scale):
        assets.append(sprint1.Asset(
            name=f"asset-{number + 1:03d}", asset_type=ASSET_TYPES[number % 6], ip_address=f"10.0.{number // 250}.{number % 250 + 1}",
            operating_system="Linux", department="Security", owner="admin1", owner_id=users["admin1"].id,
            location="Beirut", criticality=SEVERITIES[number % 4], status="Active"))
    db.session.add_all(assets)
    db.session.flush()

    for number in range(12 * scale):
        status = INCIDENT_STATUSES[number % 5]
        created = now - timedelta(days=number % 9, hours=number % 5)
        resolved = created + timedelta(hours=6 + number % 30) if status in ("Resolved", "Closed") else None
        db.session.add(sprint1.Incident(
            title=f"Incident {number + 1}", description="Seeded incident for reports and analytics.",
            category=("Malware", "Phishing", "Unauthorized Access")[number % 3], severity=SEVERITIES[(number * 3 + 1) % 4],
            reporter_id=users["employee1"].id, asset_id=assets[(number * 5) % (3 if scale == 1 else len(assets))].id,
            assigned_analyst_id=users["analyst1"].id if number % 4 else None,
            status=status, created_at=created, resolved_at=resolved))

    for number in range(16 * scale):
        status = VULNERABILITY_STATUSES[number % 5]
        created = now - timedelta(days=number % 20 + 1)
        resolved = created + timedelta(hours=12 + number % 48) if status in ("Resolved", "Closed") else None
        db.session.add(sprint1.Vulnerability(
            title=f"Vulnerability {number + 1}", description="Seeded vulnerability for search and analytics.",
            cve_identifier=f"CVE-2026-{10000 + number}", cvss_score=round(1.0 + (number * 37 % 90) / 10, 1),
            severity=SEVERITIES[(number * 7 + 2) % 4], asset_id=assets[(number * 3) % len(assets)].id,
            discovery_source="Scanner", status=status, created_at=created, resolved_at=resolved))

    for number in range(8 * scale):
        db.session.add(sprint1.Threat(
            threat_type=THREAT_TYPES[number % 5], threat_value=f"indicator-{number + 1}.example",
            description="Seeded indicator.", severity=SEVERITIES[number % 4], source="Feed",
            date_added=now - timedelta(hours=number)))

    for number in range(3 * scale):
        playbook = sprint1.Playbook(name=f"Playbook {number + 1}", description="Seeded response playbook.",
                                    incident_category=("Malware", "Phishing", "Unauthorized Access")[number % 3],
                                    severity=SEVERITIES[number % 4], created_by=users["admin1"].id)
        db.session.add(playbook)
        db.session.flush()
        for step in range(1, 5):
            db.session.add(sprint1.ResponseAction(playbook_id=playbook.id, step_number=step, status="Pending",
                                                  action_description=f"Step {step} of playbook {number + 1}"))
    db.session.commit()
    return True


def main():
    scale = int(sys.argv[sys.argv.index("--scale") + 1]) if "--scale" in sys.argv else 1
    os.environ.setdefault("PYTHON_DOTENV_DISABLED", "1")
    import app as sprint1
    with sprint1.app.app_context():
        sprint1.db.create_all()
        added = seed(sprint1, scale)
        counts = {model.__name__: sprint1.db.session.execute(
            sprint1.db.select(sprint1.func.count()).select_from(model)).scalar_one()
            for model in (sprint1.User, sprint1.Asset, sprint1.Incident, sprint1.Vulnerability,
                          sprint1.Threat, sprint1.Playbook, sprint1.ResponseAction)}
    print("seed data added" if added else "database already has data; nothing added")
    print(" ".join(f"{name}={count}" for name, count in counts.items()))


if __name__ == "__main__":
    main()
