"""
End-to-end smoke test covering every route of Services 1-3 and the
evidence scenarios required by the project (success, validation error,
unauthorized access, not found, lifecycle transitions).
Author: Zeina Sleiman

    python database/seed.py && python tests/smoke_test.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app  # noqa: E402

app = create_app()
client = app.test_client()
PASS = 0
FAIL = 0


def check(label, resp, expected):
    global PASS, FAIL
    ok = resp.status_code == expected
    PASS += ok
    FAIL += (not ok)
    body = resp.get_json() or {}
    print(f"[{'OK ' if ok else 'BAD'}] {resp.status_code:>3} (want {expected}) {label}"
          + ("" if ok else f"\n      {body}"))
    return body


def login(username, password="Passw0rd!"):
    r = client.post("/users/login", json={"username": username, "password": password})
    return r.get_json().get("token")


def H(token):
    return {"Authorization": f"Bearer {token}"}


print("\n=== Service 1: Users ===")
check("login success (admin)", client.post("/users/login", json={"username": "admin", "password": "Passw0rd!"}), 200)
check("login wrong password", client.post("/users/login", json={"username": "admin", "password": "wrong"}), 401)
check("login suspended account", client.post("/users/login", json={"username": "suspended1", "password": "Passw0rd!"}), 403)
check("login empty body", client.post("/users/login", json={}), 400)

admin, analyst, auditor, user = login("admin"), login("analyst1"), login("auditor1"), login("user1")

check("register regular user (public)", client.post("/users/register", json={
    "full_name": "New Person", "username": "newuser", "email": "new@sirms.local",
    "password": "Passw0rd!", "department": "Sales", "role": "Regular User"}), 201)
check("register duplicate username", client.post("/users/register", json={
    "full_name": "Dup", "username": "newuser", "email": "dup@sirms.local",
    "password": "Passw0rd!", "department": "Sales", "role": "Regular User"}), 409)
check("register invalid email", client.post("/users/register", json={
    "full_name": "X", "username": "bademail", "email": "not-an-email",
    "password": "Passw0rd!", "department": "Sales", "role": "Regular User"}), 400)
check("register weak password", client.post("/users/register", json={
    "full_name": "X", "username": "weakpw", "email": "weak@sirms.local",
    "password": "abc", "department": "Sales", "role": "Regular User"}), 400)
check("register missing fields", client.post("/users/register", json={"username": "x"}), 400)
check("register analyst without admin token", client.post("/users/register", json={
    "full_name": "Sneaky", "username": "sneaky", "email": "sneaky@sirms.local",
    "password": "Passw0rd!", "department": "SOC", "role": "Security Analyst"}), 403)
check("register analyst by admin", client.post("/users/register", headers=H(admin), json={
    "full_name": "Third Analyst", "username": "analyst3", "email": "analyst3@sirms.local",
    "password": "Passw0rd!", "department": "SOC", "role": "Security Analyst"}), 201)

check("get all users (admin)", client.get("/users", headers=H(admin)), 200)
check("get all users (auditor)", client.get("/users", headers=H(auditor)), 200)
check("get all users (analyst) -> forbidden", client.get("/users", headers=H(analyst)), 403)
check("get all users (no token)", client.get("/users"), 401)
check("get user by username (exists)", client.get("/users/analyst1", headers=H(admin)), 200)
check("get user by username (missing)", client.get("/users/ghost", headers=H(admin)), 404)
check("regular user views own account", client.get("/users/user1", headers=H(user)), 200)
check("regular user views other account -> forbidden", client.get("/users/admin", headers=H(user)), 403)

check("update own department (user1 = id 4)", client.put("/users/4", headers=H(user), json={"department": "Accounting"}), 200)
check("user tries to change own role -> forbidden", client.put("/users/4", headers=H(user), json={"role": "Security Administrator"}), 403)
check("admin updates user email", client.put("/users/4", headers=H(admin), json={"email": "rami.new@sirms.local"}), 200)
check("admin changes role", client.put("/users/9", headers=H(admin), json={"role": "Auditor"}), 200)
check("admin suspends account", client.put("/users/9", headers=H(admin), json={"account_status": "Suspended"}), 200)

check("delete user (analyst) -> forbidden", client.delete("/users/9", headers=H(analyst)), 403)
check("delete user (admin)", client.delete("/users/9", headers=H(admin)), 200)
check("delete missing user", client.delete("/users/999", headers=H(admin)), 404)

print("\n=== Service 2: Assets ===")
check("create asset (admin)", client.post("/assets", headers=H(admin), json={
    "asset_name": "Backup Server", "asset_type": "Server", "ip_address": "10.0.1.99",
    "department": "IT", "owner": "admin", "criticality_level": "High",
    "operating_system": "Debian 12", "location": "Beirut DC"}), 201)
check("create asset (analyst) -> forbidden", client.post("/assets", headers=H(analyst), json={
    "asset_name": "X", "asset_type": "Server", "ip_address": "10.0.1.98",
    "department": "IT", "owner": "admin", "criticality_level": "High"}), 403)
check("create asset bad IP", client.post("/assets", headers=H(admin), json={
    "asset_name": "X", "asset_type": "Server", "ip_address": "999.1.1",
    "department": "IT", "owner": "admin", "criticality_level": "High"}), 400)
check("create asset bad criticality", client.post("/assets", headers=H(admin), json={
    "asset_name": "X", "asset_type": "Server", "ip_address": "10.1.1.1",
    "department": "IT", "owner": "admin", "criticality_level": "Extreme"}), 400)
check("create asset bad type", client.post("/assets", headers=H(admin), json={
    "asset_name": "X", "asset_type": "Toaster", "ip_address": "10.1.1.1",
    "department": "IT", "owner": "admin", "criticality_level": "Low"}), 400)
check("create asset unknown owner", client.post("/assets", headers=H(admin), json={
    "asset_name": "X", "asset_type": "Server", "ip_address": "10.1.1.1",
    "department": "IT", "owner": "nobody", "criticality_level": "Low"}), 404)

check("get all assets (admin)", client.get("/assets", headers=H(admin)), 200)
check("get all assets (auditor)", client.get("/assets", headers=H(auditor)), 200)
check("get all assets (regular user) -> forbidden", client.get("/assets", headers=H(user)), 403)
check("get asset 1 (analyst)", client.get("/assets/1", headers=H(analyst)), 200)
check("get asset 999", client.get("/assets/999", headers=H(admin)), 404)
check("search by criticality", client.get("/assets/search?criticality_level=Critical", headers=H(analyst)), 200)
check("search by department", client.get("/assets/search?department=Finance", headers=H(auditor)), 200)
check("search by name", client.get("/assets/search?asset_name=server", headers=H(admin)), 200)
check("search by ip prefix", client.get("/assets/search?ip_address=10.0.1", headers=H(admin)), 200)
check("search by type", client.get("/assets/search?asset_type=Workstation", headers=H(admin)), 200)
check("search no params", client.get("/assets/search", headers=H(admin)), 400)
check("search unknown param", client.get("/assets/search?color=red", headers=H(admin)), 400)
body = check("search with LIKE wildcard is literal", client.get("/assets/search?asset_name=%25", headers=H(admin)), 200)
assert body["count"] == 0, "wildcard must not match everything"

check("update asset (admin)", client.put("/assets/10", headers=H(admin), json={"criticality_level": "Medium", "status": "Under Maintenance"}), 200)
check("update asset bad status", client.put("/assets/10", headers=H(admin), json={"status": "Broken"}), 400)
check("update asset (auditor) -> forbidden", client.put("/assets/10", headers=H(auditor), json={"status": "Active"}), 403)
check("delete asset linked to incident -> conflict", client.delete("/assets/1", headers=H(admin)), 409)
check("delete asset (analyst) -> forbidden", client.delete("/assets/11", headers=H(analyst)), 403)
check("delete asset (admin)", client.delete("/assets/11", headers=H(admin)), 200)

print("\n=== Service 3: Incidents ===")
check("create incident (regular user)", client.post("/incidents", headers=H(user), json={
    "title": "Ransomware note on screen", "description": "Files encrypted, note displayed.",
    "category": "Malware Infection", "severity": "Critical", "affected_asset": 2}), 201)
check("create incident (admin)", client.post("/incidents", headers=H(admin), json={
    "title": "DDoS on web portal", "description": "Traffic spike 50x normal.",
    "category": "Denial of Service", "severity": "High", "reporter": "user1", "affected_asset": 3}), 201)
check("create incident (auditor) -> forbidden", client.post("/incidents", headers=H(auditor), json={
    "title": "X", "description": "X", "category": "Other", "severity": "Low", "affected_asset": 1}), 403)
check("create incident missing affected_asset", client.post("/incidents", headers=H(user), json={
    "title": "X", "description": "X", "category": "Other", "severity": "Low"}), 400)
check("create incident bad severity", client.post("/incidents", headers=H(user), json={
    "title": "X", "description": "X", "category": "Other", "severity": "Urgent", "affected_asset": 1}), 400)
check("create incident missing fields", client.post("/incidents", headers=H(user), json={"title": "X"}), 400)
check("create incident unknown asset", client.post("/incidents", headers=H(user), json={
    "title": "X", "description": "X", "category": "Other", "severity": "Low", "affected_asset": 999}), 404)

check("get all incidents (admin)", client.get("/incidents", headers=H(admin)), 200)
check("get all incidents (auditor)", client.get("/incidents", headers=H(auditor)), 200)
check("get all incidents (user) -> forbidden", client.get("/incidents", headers=H(user)), 403)
check("get incident 1 (admin)", client.get("/incidents/1", headers=H(admin)), 200)
check("get incident 999", client.get("/incidents/999", headers=H(admin)), 404)
check("user views own incident (7)", client.get("/incidents/7", headers=H(user)), 200)
check("user views admin-reported incident (3) -> forbidden", client.get("/incidents/3", headers=H(user)), 403)
check("analyst views unassigned incident -> forbidden", client.get("/incidents/1", headers=H(analyst)), 403)

check("assign to analyst (admin)", client.put("/incidents/1/assign", headers=H(admin), json={"analyst_id": 2}), 200)
check("assign to non-analyst -> rejected", client.put("/incidents/1/assign", headers=H(admin), json={"analyst_id": 3}), 400)
check("assign (analyst) -> forbidden", client.put("/incidents/2/assign", headers=H(analyst), json={"analyst_id": 2}), 403)
check("assign unknown analyst", client.put("/incidents/1/assign", headers=H(admin), json={"analyst_id": 999}), 404)
check("analyst views assigned incident", client.get("/incidents/1", headers=H(analyst)), 200)

check("status Open -> Closed (skip) rejected", client.put("/incidents/1/status", headers=H(analyst), json={"status": "Closed"}), 400)
check("status Open -> Under Investigation", client.put("/incidents/1/status", headers=H(analyst), json={"status": "Under Investigation"}), 200)
check("add note (analyst)", client.post("/incidents/1/notes", headers=H(analyst), json={"note_content": "Collected mail headers; sender domain is spoofed."}), 201)
check("add note (user) -> forbidden", client.post("/incidents/1/notes", headers=H(user), json={"note_content": "hi"}), 403)
check("add note empty", client.post("/incidents/1/notes", headers=H(analyst), json={"note_content": ""}), 400)
check("status -> Mitigated", client.put("/incidents/1/status", headers=H(analyst), json={"status": "Mitigated"}), 200)
check("status -> Resolved", client.put("/incidents/1/status", headers=H(analyst), json={"status": "Resolved"}), 200)
check("status -> Closed", client.put("/incidents/1/status", headers=H(analyst), json={"status": "Closed"}), 200)
check("status after Closed rejected", client.put("/incidents/1/status", headers=H(admin), json={"status": "Open"}), 400)
check("status (user) -> forbidden", client.put("/incidents/2/status", headers=H(user), json={"status": "Under Investigation"}), 403)
check("analyst updates unassigned incident -> forbidden", client.put("/incidents/2/status", headers=H(analyst), json={"status": "Under Investigation"}), 403)
body = check("get incident 1 with notes", client.get("/incidents/1", headers=H(admin)), 200)
assert body["incident"]["investigation_notes"], "notes should be present"
assert body["incident"]["status"] == "Closed"

print("\n=== Audit log check ===")
with app.app_context():
    from app.models import AuditLog, Notification
    logs = AuditLog.query.all()
    actions = sorted({l.action_performed for l in logs})
    print(f"{len(logs)} audit log rows. Actions recorded: {actions}")
    print(f"{Notification.query.count()} notification(s) created on incident assignment.")

print(f"\nPASSED: {PASS}   FAILED: {FAIL}")
sys.exit(1 if FAIL else 0)
