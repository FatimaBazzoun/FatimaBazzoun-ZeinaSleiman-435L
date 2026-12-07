"""
Database Indexing evidence for Service 3 (Incident Management):
    python -m profiling.incident_indexes
Author: Zeina Sleiman

Makes a temporary database with 60,000 generated incidents (97% Closed, spread over
700 days), then shows EXPLAIN QUERY PLAN and timings for the analytics queries
without the Sprint II indexes (before) and with them (after).
"""
import os
import sqlite3
import statistics
import tempfile
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import insert

from app import create_app
from app.auth import generate_token
from app.extensions import db
from app.models import Asset, Incident, User
from app.models.incident import INCIDENT_INDEXES, ensure_incident_indexes

ROWS = 60000
WEEK_AGO = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
QUERIES = (
    ("Open critical incidents",
     "SELECT count(*) FROM incidents WHERE severity = 'Critical' "
     "AND status IN ('Open', 'Under Investigation', 'Mitigated')", ()),
    ("Incidents created in the last 7 days",
     "SELECT count(*) FROM incidents WHERE creation_date >= ?", (WEEK_AGO,)),
    ("Open incidents of one asset",
     "SELECT count(*) FROM incidents WHERE asset_id = ? AND status = 'Open'", (17,)),
)


def build():
    path = os.path.join(tempfile.mkdtemp(prefix="sirms_index_"), "index.db").replace("\\", "/")
    app = create_app({"ENV_NAME": "testing", "TESTING": True, "SQLALCHEMY_DATABASE_URI": "sqlite:///" + path,
                      "SECRET_KEY": "profiling-only-key-" + "0" * 32, "SERVICES": ("incidents",)})
    now = datetime.now(timezone.utc)
    with app.app_context():
        db.session.execute(insert(User), [{"full_name": "Admin", "username": "admin", "email": "admin@sirms.test",
                                           "password_hash": "x", "department": "SOC",
                                           "role": "Security Administrator", "account_status": "Active"}])
        db.session.execute(insert(Asset), [{"asset_name": f"Asset {n:03d}", "asset_type": "Server",
                                            "ip_address": f"10.0.{n // 250}.{n % 250 + 1}", "owner_id": 1,
                                            "department": "IT", "criticality_level": "High", "status": "Active"}
                                           for n in range(500)])
        db.session.execute(insert(Incident), [
            {"title": f"Incident {n}", "description": "Generated incident", "category": "Other",
             "severity": ("Low", "Medium", "High", "Critical")[(n // 7) % 4], "reporter_id": 1,
             "asset_id": n % 500 + 1,
             "status": ("Open", "Under Investigation", "Mitigated", "Resolved")[n % 4] if n % 100 < 3 else "Closed",
             "creation_date": now - timedelta(minutes=n * 17)} for n in range(ROWS)])
        db.session.commit()
        token = generate_token(db.session.get(User, 1))
    return app, path, {"Authorization": f"Bearer {token}"}


def measure(path, app, headers):
    connection = sqlite3.connect(path)
    results = []
    for title, sql, parameters in QUERIES:
        plan = [row[3] for row in connection.execute("EXPLAIN QUERY PLAN " + sql, parameters)]
        times = []
        for _ in range(200):
            started = time.perf_counter()
            connection.execute(sql, parameters).fetchall()
            times.append((time.perf_counter() - started) * 1000)
        results.append((title, sql, plan, statistics.median(times)))
    connection.close()
    client = app.test_client()
    times = []
    for _ in range(20):
        started = time.perf_counter()
        assert client.get("/incidents/analytics?days=7", headers=headers).status_code == 200
        times.append((time.perf_counter() - started) * 1000)
    return results, statistics.median(times)


def main():
    app, path, headers = build()
    with app.app_context():
        for index in INCIDENT_INDEXES:
            index.drop(db.engine, checkfirst=True)
        before, before_api = measure(path, app, headers)
        ensure_incident_indexes(db.engine)
        after, after_api = measure(path, app, headers)
    print("Service: incidents | Enhancement: Database Indexing | Student: Zeina Sleiman")
    print(f"Table incidents: {ROWS:,} generated rows, 97% Closed. Times: median of 200 runs for each query.")
    print("Indexes added: " + ", ".join(index.name for index in INCIDENT_INDEXES))
    for (title, sql, plan_before, ms_before), (_, _, plan_after, ms_after) in zip(before, after):
        print(f"\n{title}\n  SQL:    {sql}")
        print(f"  BEFORE: {' | '.join(plan_before)}\n          {ms_before:.3f} ms")
        print(f"  AFTER:  {' | '.join(plan_after)}\n          {ms_after:.3f} ms   ({(ms_after - ms_before) / ms_before * 100:+.1f}%)")
    print(f"\nGET /incidents/analytics?days=7 (median of 20 requests)\n  BEFORE: {before_api:.1f} ms\n"
          f"  AFTER:  {after_api:.1f} ms   ({(after_api - before_api) / before_api * 100:+.1f}%)")


if __name__ == "__main__":
    main()
