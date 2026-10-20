# Asset Management Service

## Purpose and assignment scope

Service 2 manages organizational assets that can be affected by security
incidents. This document describes the implemented API contract and database
design required by the assignment. It is not execution evidence or a finished
report. Student screenshots and member attribution must come from actual work.

All owned routes use /Fatima-Bazzoun-Zeina. The existing /assets compatibility
aliases remain working; no existing User or Asset route was removed.
No extra Department-management or future-service endpoints were introduced.

## Required APIs

Paths below are relative to /Fatima-Bazzoun-Zeina.

| Assignment API | Method and path | Authorized roles | Success |
| --- | --- | --- | --- |
| 1 Add asset | POST /assets | Security Administrator | 201: message, asset_id, asset |
| 2 Update asset | PUT /assets/{id} | Security Administrator | 200: message, asset_id, asset |
| 3 Delete asset | DELETE /assets/{id} | Security Administrator | 200: message, asset_id |
| 4 Retrieve all | GET /assets | Administrator, Auditor | 200: Asset JSON array |
| 5 Retrieve specific | GET /assets/{id} | Administrator, Analyst, Auditor | 200: Asset object |
| 6 Search | GET /assets/search | Administrator, Analyst, Auditor | 200: matching Asset array |
| Global administrator history requirement | GET /assets/{id}/history | Security Administrator | 200: asset_id, history |

Regular Employees have no Asset Management access. Auditors are read-only.
JWT Bearer authentication identifies the current User; the account must be
Active and its current role must allow the requested operation.
Role changes take effect on subsequent requests without issuing a new token.
Passwords are hashed by the existing User service; no credentials are returned
by Asset endpoints.

## Asset fields and validation

Asset objects contain id, name, asset_type, ip_address, operating_system,
department, department_id, owner, owner_id, location, criticality and status.

Create requires name, asset_type, ip_address, department, owner and criticality.
Status defaults to Active. OS/location are optional and accept null, preserving
existing requests and the assignment's create-required field list.

| Field | Rule |
| --- | --- |
| name, department, owner | Non-empty string, maximum 100 characters, no control characters |
| operating_system, location | Same string rules when supplied, or null |
| asset_type | Server, Workstation, Database, Application, Network Device, Cloud Resource |
| ip_address | Valid IPv4 or IPv6, normalized using ipaddress |
| criticality | Low, Medium, High, Critical |
| status | Active, Inactive, Under Maintenance |
| owner_id | Optional positive existing User ID, or null to unlink |
| id, department_id | Server-managed; clients cannot assign them |

Fixed choices normalize to their canonical spelling. Criticality is stored as
a validated string, not an unexplained numeric scale. Duplicate asset names/IPs
are not prohibited by the assignment, so no extra uniqueness restriction is
invented.

Example create request body (illustrative, not captured evidence):

```json
{
  "name": "SOC Application Server",
  "asset_type": "Server",
  "ip_address": "198.51.100.10",
  "operating_system": "Ubuntu 24.04",
  "department": "Security Operations",
  "owner": "An existing owner's username",
  "location": "Lab A",
  "criticality": "High"
}
```

The owner text is linked only if it uniquely identifies an existing User by
username, full name or email. An explicit owner_id must reference a real User;
supplied owner text must identify that same User. Unmatched/ambiguous legacy
owner text remains intact with no guessed relationship.

PUT accepts the mutable fields above. It supports all assignment-required
changes: name, owner, department, criticality and status. OS/location, type and
IP updates are also preserved from the existing implementation.
Empty/no-op updates, unsupported fields and invalid JSON return 400.

## Search and JSON responses

At least one supported query parameter is required:
name, asset_type, ip_address, department or criticality.
Multiple filters use AND. Name/type/department use case-insensitive substring
matching; percent and underscore are literal input, not SQL wildcards.
IP and criticality use normalized exact matching. Repeated, blank, unsupported,
overlong or invalid query values are rejected.

GET-all and search return JSON arrays, including [] for an empty result.
GET-one returns one Asset object. POST/PUT wrap the Asset under asset and
retain the existing asset_id/message fields. A successful DELETE returns
message and asset_id, without deleting unrelated records.

History returns an object containing asset_id and history. Each entry has
id, asset_id, action, timestamp (UTC ending Z), user_id and changes.
Create stores after; update stores changed fields with before/after; delete
stores before. History remains available when the Asset row has been deleted.

| HTTP | Meaning |
| --- | --- |
| 200 / 201 | Successful operation / asset creation |
| 400 | Missing/invalid input, malformed JSON, invalid search or no-op |
| 401 | Missing/invalid/expired JWT or unavailable/inactive/suspended account |
| 403 | Authenticated role lacks permission |
| 404 | Missing asset; also used for out-of-range resource IDs |
| 409 | Protected relationship/integrity conflict; operation rolled back |

Handled errors use the existing {"error": "meaningful description"} structure.
SQLAlchemy parameterized queries and field validation prevent raw SQL input.

## Database tables and relationships

- Asset contains the fields listed above. owner_id references User.id with
  restrictive deletion. Existing department text is retained for compatibility.
- Department contains id, name and unique name_key. Asset.department_id
  references Department.id with ON DELETE RESTRICT. Names differing only by
  Unicode casefold use one Department. Creates and department updates link
  this relationship automatically using an atomic upsert.
- AssetHistory stores immutable action, timestamp, actor User ID and changes.
  It deliberately has no Asset FK so deleting an Asset cannot erase history.
  The User API protects accounts referenced as history actors.

Asset CRUD and its history entry share a transaction. Relationship/history
integrity failures roll back together. Deletion never cascades to users,
departments, history or another service's records. Asset IDs are allocated
above active and retained-history IDs inside INSERT, so deleted IDs are not
reused and histories do not merge.

## Safe migration and existing data

Service 1 and Service 2 now run sequentially from the original main branch,
one Flask app, one existing instance/security.db, on port 5000.
The temporary development server was stopped. The older worktree is retained
only as a safety copy; Service 2 is reviewed and committed on main.

The backup-first migration on the original database added only:

```sql
CREATE TABLE department (
  id INTEGER PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  name_key VARCHAR(200) NOT NULL UNIQUE
);
ALTER TABLE asset ADD COLUMN department_id INTEGER
  REFERENCES department(id) ON DELETE RESTRICT;
CREATE INDEX ix_asset_department_id ON asset(department_id);
```

Legacy Asset department_id values were populated without changing original
department text or other original fields. Backup:
instance/backups/security-asset-management-20261020T175734007303Z.db.
The migration never drops/rebuilds tables or resets credentials.
Dry-run is read-only; rerunning a compatible migration performs no writes.

Private manual-test setup reuses the existing administrator and added only
three disposable Analyst/Auditor/Employee accounts. It did not reset existing
passwords or roles. Setup backup:
instance/backups/security-asset-postman-setup-20261020T175840670118Z.db.
Do not rerun provisioning merely to retake screenshots.

From the project root:

```powershell
.\.venv\Scripts\python.exe migrations\asset_management_migration.py --database instance/security.db --dry-run
# Server is already running; start only if port 5000 is free:
.\.venv\Scripts\python.exe -m flask --app app run --host 127.0.0.1 --port 5000 --no-reload
```

## Verification and required report evidence

Previous complete isolated pytest run: 791 passed in 23.89s, including all
Service 1 regressions and 346 new Asset/security/migration cases. Production
source was transferred unchanged; pytest was not rerun for collection/docs
simplification. Tests remain local and are not proposed for Git.

The reduced collection contains 19 requests: four prepared-account login
prerequisites and 15 report/evidence scenarios. Its isolated execution passed
19 requests and 77 assertions with zero failures. This run used a temporary
database copy, not the live Asset records. Student screenshots are pending.

The report must include multiple asset creations and inserted DB rows,
criticality storage explanation, before/after update and database changes,
authorized/unauthorized deletion, all-assets response explanation, existing
and missing Asset retrieval, and all five search criteria with explanations.
Include representative validation/error output and authorization reasoning.
Do not repeat every pytest matrix as screenshots. General successful/failed
login and missing-authentication evidence already belong to the User section.

## Outstanding assignment dependencies

Service 3 now implements Incident.asset_id -> Asset.id with restrictive
deletion and validates affected assets on Incident creation. Service 7 now adds
Vulnerability.asset_id -> Asset.id with restrictive deletion, validated on an
isolated database and activated with a backup-first migration. Independent-service
Asset API integration remains pending the agreed architecture stage.
Service 5 now adds atomic local audit entries for Asset create/update/delete
and denied access, in addition to retained Asset history. Isolated regressions
passed; activation on main completed after the student's explicit approval.
Independent HTTP audit delivery still needs an agreed endpoint/auth/retry contract.

The assignment's independent-service/API-communication architecture is not
yet complete. These dependencies are explicitly pending, not silently marked
finished. No unrelated service was implemented in this batch.
