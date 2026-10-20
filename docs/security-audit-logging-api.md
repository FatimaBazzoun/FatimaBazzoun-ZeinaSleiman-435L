# Security Audit Logging Service

Service 5 records security activity and provides read/search/admin-deletion
operations. All owned routes are prefixed /Fatima-Bazzoun-Zeina. This is API
documentation, not a completed report or a claim of student screenshots.

## Required APIs and authorization

Paths below are relative to the full-name prefix.

| Operation | Method/path | Administrator | Analyst | Auditor | Employee |
| --- | --- | --- | --- | --- | --- |
| Create log | POST /logs | Yes | No | No | No |
| Retrieve all | GET /logs | Yes | No | Yes | No |
| Retrieve specific | GET /logs/{id} | Yes | Yes | Yes | No |
| Search | GET /logs/search | Yes | Yes | Yes | No |
| Delete | DELETE /logs/{id} | Yes | No | No | No |
| Retrieve by user | GET /logs/user/{user_id} | Yes | No | Yes | No |

This follows the explicit Service 5 matrix, which permits Analyst search and
specific retrieval even though the search prose mentions administrators and
auditors only. Authentication uses the existing JWT secret/expiry and password
hashing; current database account status and role are checked on every protected
request. Analyst cannot list all logs, retrieve by-user, create or delete.
Employees cannot access any log API, including their own records.

No PUT/PATCH log endpoint exists: both return 405. No extra audit/report/export
API or future-service implementation was added.

## Table, relationships and immutability

audit_log fields: id (integer PK/AUTOINCREMENT), user_id (nullable restrictive
User FK), action (100), description (text), timestamp (actual UTC), severity
(20), related_service (100). All except user_id are non-null. Severity CHECK:
Information, Warning, Error, Critical. User and timestamp indexes support lookup.
User.audit_logs / AuditLog.user express the one-to-many relationship.

User ID is null only for automatic events where no verified existing identity
can be asserted: missing/invalid JWTs, failed login and public self-registration.
Do not invent a system account or attribute an attacker's guessed login to a
victim. Public USER_CREATED descriptions contain the real new account ID while
the unauthenticated actor remains null. Authenticated events use the verified
current User ID. Manual POST requires a positive existing user_id, never null.

SQLite BEFORE UPDATE trigger audit_log_immutable aborts updates, including
ORM/Core/direct SQL updates. No automatic metadata changes overwrite an old
entry. Only authorized Administrator API deletion is provided; each deletion
appends a separate AUDIT_LOG_DELETED record atomically. AUTOINCREMENT prevents
deleted log IDs being reused and confused with different historical records.

Retained logs restrict User deletion (409), including loaded ORM relationships.
No logs are cascaded, their user_id silently nulled, or unrelated records deleted.
Existing unreferenced-user deletion still works; old User regression tests pass.
An administrator must make an explicit retention decision rather than deleting
evidence automatically to remove an account. No soft-delete redesign was added.

## Requests and validation

POST requires exactly these fields. Illustrative format, not captured evidence:

```json
{
  "user_id": 1,
  "action": "MANUAL_REVIEW",
  "description": "Explicit disposable manual review example.",
  "severity": "Information",
  "related_service": "Security Audit Logging"
}
```

Use a real existing User ID, not the illustrative number. Administrator may
create a manual record relating to another user. Keep manual descriptions
honest; do not present a manually entered scenario as an automatically observed
attack. Distinct actual automatic records below prove system event generation.

action and related_service: non-empty strings <=100, no controls. Description:
non-empty <=10,000, ordinary multiline text allowed, unsafe controls rejected.
Severity accepts canonical levels case-insensitively. IDs must be positive
SQLite-range integers, not strings, floats or booleans. Reject malformed/nonobject/
empty JSON, missing/unknown fields and client-provided id/timestamp. Repeated
manual descriptions are allowed; the assignment does not require log uniqueness.

GET-all returns an array, GET-specific one object, and by-user an array filtered
by exact User ID. Existing user with no activity returns []/200; missing user
returns 404. Anonymous entries are not falsely included in a user's records.
Results are ordered by timestamp then ID. Missing/out-of-range log IDs return 404.

Search filters:

| Query parameter | Behavior |
| --- | --- |
| user_id | Exact positive User ID; unknown ID yields no matches |
| date | Exact valid UTC date YYYY-MM-DD; includes midnight through the day's end |
| action | Case-insensitive literal substring |
| severity | Exact canonical log severity |
| related_service | Case-insensitive literal substring |

Filters combine using AND. No filters returns all records for authorized search
roles; no matches returns []/200. Reject unknown/repeated/blank filters, overlong
values, invalid dates/IDs/severities and controls with 400. Escape SQL wildcard
characters in substring searches and bind parameters, not concatenated SQL.

## Automatic integration with Services 1–4

SecurityAuditService is the local shared writer; caller mutation and required
audit append share the same transaction. If audit storage fails, roll back the
mutation and return 503. If business integrity checks fail, roll back its pending
log too; do not claim a successful action that did not commit. Login-success
and last_login_at are also atomic. No secret or raw request body is recorded.

| Actual operation | Automatic action | Service |
| --- | --- | --- |
| Successful login | LOGIN_SUCCESS | Users and Identity Management |
| Failed login, including malformed login input | LOGIN_FAILURE | Users and Identity Management |
| Registration / profile update / deletion | USER_CREATED / USER_UPDATED / USER_DELETED | Users and Identity Management |
| Assign / update / remove role | ROLE_CHANGED | Users and Identity Management |
| Asset create / update / delete | ASSET_CREATED / ASSET_UPDATED / ASSET_DELETED | Asset Management |
| Incident create | INCIDENT_CREATED | Incident Management |
| Analyst assignment | INCIDENT_ASSIGNED | Incident Management |
| Status change / note added | INCIDENT_STATUS_CHANGED / INVESTIGATION_NOTE_CREATED | Incident Management |
| Threat create / update / delete | THREAT_CREATED / THREAT_UPDATED / THREAT_DELETED | Threat Intelligence |
| Explicit log create / delete | AUDIT_LOG_CREATED / AUDIT_LOG_DELETED | Security Audit Logging |
| Missing/invalid authentication or role/record-scope denial (401/403) | UNAUTHORIZED_ACCESS | Actual requested service |

Successful actions use Information; authentication/permission failures Warning.
Manual records may use all four levels. Denied requests are logged before the
denial response is sent. If that logging fails, return 503 while access remains
denied; no protected action is performed. Hook records fixed route templates,
method and response code only, not JWT headers, query strings, passwords,
unverified usernames, hashes or arbitrary client data. No fake historical logs
are backfilled. Successful read operations are not logged unnecessarily.

These activated local integrations close the earlier Service 1–4 audit-writing dependency.
They do not implement the assignment's independent-service
HTTP architecture. That remains an explicit integration task; no HTTP delivery,
retry or remote success is claimed. Services 6–9 are not implemented here.

## Responses and failures

POST: 201 with message, log_id, log. DELETE: 200 with message, log_id.
GET-specific: object; list/search/by-user: arrays. Each log contains the seven
documented fields; timestamp is ISO UTC ending Z. No User profile or credentials
are embedded. Errors preserve {"error": "meaningful explanation"}.

400 input; 401 JWT/account; 403 role/scope; 404 missing log/user; 405 unsupported
update; 409 integrity/restrictive references; 503 required audit persistence
unavailable (operation rolled back or access remains denied).

## Safe migration and activation

Migration creates only audit_log, two indexes and its immutable-update trigger.
It backs up first, uses a transaction, validates integrity/FKs, refuses incompatible
tables/indexes/triggers or existing FK violations, supports read-only dry-run,
and is a no-op for a compatible schema. No existing rows/passwords are rewritten.

After explicit student approval, the live migration and server restart completed.
Backup: instance/backups/security-security-audit-20261020T190449340951Z.db.
Every original row matched the backup: 18 users, six assets, five histories,
six departments, two incidents, one note and two threats. Integrity was ok and
foreign-key violations zero. The new audit table was empty after migration;
no historical activities were fabricated or test records copied into main.
Port 5000 now serves Services 1–5 with automatic local logging enabled.

For reproducibility, from the original directory (start only when stopped):

```powershell
.\.venv\Scripts\python.exe migrations\security_audit_migration.py --database instance/security.db --dry-run
.\.venv\Scripts\python.exe migrations\security_audit_migration.py --database instance/security.db
# Only after stopping the old Flask process gracefully:
.\.venv\Scripts\python.exe -m flask --app app run --host 127.0.0.1 --port 5000 --no-reload
```

Preserve the existing ignored .env / JWT_SECRET_KEY and database URL. Confirm
the migrated path matches SQLALCHEMY_DATABASE_URI. Do not start the new code
against an unmigrated database: required logging will fail closed with 503.

## Verification and evidence handoff

Actual isolated pytest: **1,750 passed in 53.11s** (1,476 existing +274 new).
Dedicated suite: 274 passed in 7.24s after fixing a rejected-request outage
response bug. Covers six endpoints/four roles, JWT/status, validation/search,
UTC dates, anonymous attribution, immutable trigger, retention, every actual
mutation event in Services 1–4, and transaction rollback during audit outages.
No measured coverage percentage; pytest files remain local-only, not Git staging.

One Service 5 v2.1 collection: 21 requests (five prerequisites +16 evidence),
86 assertions, zero failures on a temporary copy at port 5002. JSON conversion/
lint: 21 scanned, zero errors/warnings. No live collection run or screenshots.
Prepared private environment reuses existing four-role credentials read-only,
without resetting accounts. The collection creates only disposable records;
one fresh quiet user supports the assignment's explicit no-logs scenario.
Student Desktop execution and genuine screenshots remain pending. Fresh pre-commit
regression verification: 1,750 passed in 63.08s. No live collection run was performed.
