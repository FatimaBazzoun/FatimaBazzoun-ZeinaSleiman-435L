"""
Repeatable profiling workloads for Services 1-3. Author: Zeina Sleiman

Each workload builds a new SQLite database in a temporary folder, fills it
with a fixed amount of generated data and sends real HTTP requests to the
real service routes through the Flask test client. The random generator has
a fixed seed, so every run sends the same requests in the same order.
The student demonstration database is never opened.
"""
import os
import random
import tempfile

from sqlalchemy import insert

from app import create_app
from app.auth import generate_token
from app.extensions import db
from app.models import Asset, Incident, User

SEED = 435
FAKE_HASH = "$2b$12$" + "x" * 53          # bulk users never log in
DEPARTMENTS = ("Finance", "HR", "IT", "Marketing", "SOC")
SEVERITIES = ("Low", "Medium", "High", "Critical")
CATEGORIES = ("Malware Infection", "Unauthorized Access", "Phishing Attack", "Data Leakage")

SIZES = {
    "users": {"users": 20000, "assets": 0, "incidents": 0, "requests": 200},
    "assets": {"users": 500, "assets": 2000, "incidents": 0, "requests": 20},
    "incidents": {"users": 500, "assets": 500, "incidents": 2000, "requests": 20},
}
DESCRIPTION = {
    "users": "200 x GET /users/<username> with 20,000 users in the table",
    "assets": "20 x GET /assets with 2,000 assets owned by 500 users",
    "incidents": "20 x GET /incidents with 2,000 incidents, 500 reporters, 500 assets",
}


def build(service):
    """Create the app and the data set for one service. Returns (app, headers, usernames)."""
    size = SIZES[service]
    folder = tempfile.mkdtemp(prefix=f"sirms_profile_{service}_")
    path = os.path.join(folder, "profile.db").replace("\\", "/")
    app = create_app({"ENV_NAME": "testing", "TESTING": True,
                      "SQLALCHEMY_DATABASE_URI": "sqlite:///" + path,
                      "SECRET_KEY": "profiling-only-key-" + "0" * 32, "SERVICES": (service,)})
    with app.app_context():
        usernames = [f"user{n:05d}" for n in range(size["users"])]
        db.session.execute(insert(User), [
            {"full_name": f"Generated User {n}", "username": name, "email": f"{name}@sirms.test",
             "password_hash": FAKE_HASH, "department": DEPARTMENTS[n % 5],
             "role": "Security Administrator" if n == 0 else
                     "Security Analyst" if n % 10 == 1 else "Regular User",
             "account_status": "Active"} for n, name in enumerate(usernames)])
        if size["assets"]:
            db.session.execute(insert(Asset), [
                {"asset_name": f"Asset {n:04d}", "asset_type": "Server", "ip_address": f"10.{n // 250}.{n % 250}.1",
                 "owner_id": n % size["users"] + 1, "department": DEPARTMENTS[n % 5],
                 "criticality_level": SEVERITIES[n % 4], "status": "Active"} for n in range(size["assets"])])
        if size["incidents"]:
            db.session.execute(insert(Incident), [
                {"title": f"Incident {n:04d}", "description": "Generated incident for profiling.",
                 "category": CATEGORIES[n % 4], "severity": SEVERITIES[n % 4],
                 "reporter_id": (n * 7) % size["users"] + 1, "asset_id": n % size["assets"] + 1,
                 "assigned_analyst_id": (n % 50) * 10 + 2 if n % 2 else None,
                 "status": "Open"} for n in range(size["incidents"])])
        db.session.commit()
        token = generate_token(db.session.get(User, 1))
    return app, {"Authorization": f"Bearer {token}"}, usernames


def run(service, app, headers, usernames, requests=None):
    """Send the fixed request sequence. Returns the number of 200 responses."""
    count = requests or SIZES[service]["requests"]
    client = app.test_client()
    rng = random.Random(SEED)
    ok = 0
    for _ in range(count):
        if service == "users":
            response = client.get(f"/users/{rng.choice(usernames).upper()}", headers=headers)
        else:
            response = client.get(f"/{service}", headers=headers)
        ok += response.status_code == 200
    assert ok == count, f"{count - ok} requests failed"
    return ok
