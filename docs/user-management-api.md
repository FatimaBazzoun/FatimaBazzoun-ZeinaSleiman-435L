# Users and Identity Management API

All Service 1 paths use /Fatima-Bazzoun-Zeina. The existing six User APIs and
Asset routes are preserved. Service 5 automatic audit logging is a pending
integration, not an implemented feature of this batch.

## Authentication and validation

Werkzeug hashes/verifies passwords; only hashes are stored. Registration
requires 8 to 1024 password characters. JWTs expire after eight hours and use
the string user ID as their subject. Protected clients send:

```http
Authorization: Bearer <access_token>
```

The database account must exist, be Active, and have a currently permitted role.
Permissions are re-evaluated for every request, so role changes affect an
existing token immediately. Login rejects inactive/suspended accounts with the
same generic Invalid credentials error as an incorrect password.

New JWTs include an HMAC account binding that does not expose the password hash.
It prevents tokens for a deleted account being accepted for a replacement
account when SQLite reuses an ID. Already issued tokens without this claim
remain compatible until their existing expiration. That compatibility window
does not provide the new account-binding guarantee; use fresh logins for this
batch's evidence.

Registration/profile validation rejects malformed/non-object JSON, missing or
incorrectly typed fields, empty strings, control characters, overlong values,
invalid conventional email formats, and unsupported fields. Plus-addressed
email is supported. Username and email are independent, case-insensitively
unique fields, protected by HTTP checks and SQLite unique expression indexes.
Passwords, password hashes, and JWT secrets never appear in user responses.

Browser GET /users/login matches the protected username lookup and returns 401.
Login must be an unauthenticated JSON POST, not browser navigation.

## Existing six APIs

All paths in the tables are relative to /Fatima-Bazzoun-Zeina.

| Method and path | Allowed callers | Input and response |
| --- | --- | --- |
| POST /users/register | Public/Employee: ordinary self-registration; Administrator: any supported role; Analyst/Auditor supplied JWTs denied | full_name, username, email, password, department, role. 201: message, user_id, username, email, role, created_at, last_login_at. |
| POST /users/login | Any Active account with a supported role | username OR email, plus password. 200: message, access_token, role. |
| PUT /users/{id} | Administrator: any permitted profile; Employee: own only | Only full_name, email, department. 200: message and safe user. |
| DELETE /users/{id} | Administrator, subject to safeguards | No body. 200: message and user_id. |
| GET /users | Administrator/Auditor | 200: object containing users array. |
| GET /users/{username} | Administrator/Auditor: any; Employee: own only | 200: object containing user. Unknown username: 404. |

Optional authentication on registration still verifies a supplied token and
requires an Active account with a registration-permitted role. Anonymous
registration can never create a privileged role. Registration controls initial
account_status (Active); clients cannot set account status, IDs, hashes, or
activity dates. Analysts and Auditors cannot create users even when requesting
an ordinary role. A profile update rejects username/password/role/status/date
changes. No-op profile updates return 400.

Example login:

```json
{
  "username": "{{admin_username}}",
  "password": "{{admin_password}}"
}
```

Example profile update:

```json
{
  "full_name": "Updated Employee",
  "email": "{{unique_update_email}}",
  "department": "Security Operations"
}
```

## Role management and permission viewing

The assignment requires these capabilities but does not prescribe their URLs.
This batch adds the following five method/path combinations.

| Method and path | Allowed callers | Behavior |
| --- | --- | --- |
| GET /roles | Administrator/Auditor | Four role names with implemented Service 1 permissions. |
| GET /users/{id}/role | Administrator/Auditor: any; Employee: own only | user_id, role, permissions, scope. Analyst denied. |
| POST /users/{id}/role | Administrator | Assign an elevated role to an ordinary employee. Existing elevated assignment: 409, use PUT. |
| PUT /users/{id}/role | Administrator | Change the current assignment to another supported role. |
| DELETE /users/{id}/role | Administrator | Remove the elevated assignment, restoring Regular Employee/User. No body. |

POST/PUT accept exactly one role field:

```json
{
  "role": "Security Analyst"
}
```

The existing model has one primary role per user. Removal restores ordinary
self-service instead of setting NULL or inventing a fifth role. No-op role
changes return 400. The final Active Security Administrator cannot be demoted
or have its assignment removed (409). A conditional SQL update checks this in
the same database statement as the role change. Self-demotion requires another
Active administrator to remain.

Role mutations return message, previous_role, user_id, role, permissions, and
scope. The catalog returns roles and scope. The catalog explicitly covers
Users and Identity Management only; it does not advertise capabilities for
unfinished services. Auditors cannot mutate roles; employees can view only
their own assignment.

## User JSON and dates

The safe user object contains id, full_name, username, email, department, role,
account_status, created_at, last_login_at. Existing fields are retained; dates
are additive. GET-one returns this under user; GET-all under users.

New registrations store the actual UTC creation time. Successful login updates
last_login_at; failed/disabled-account login does not. Dates are ISO 8601 UTC
strings ending in Z. Old unknown dates remain null. Historical values are
never invented or backfilled, and migration preserves existing date values.

## Safe deletion

Deletion preserves the existing guarded hard-delete behavior. It rejects
self-deletion (400), protects the remaining Active administrator, rejects
Asset.owner_id references (409), and rejects AssetHistory.user_id actor
references (409). Other foreign-key violations roll back with 409. There is no
cascade to assets, history, or unrelated records.

Soft deletion would change existing authentication, uniqueness, and retrieval
semantics, so it is not introduced here. Service 3 now adds restrictive Incident
reporter/assignee and InvestigationNote author references; deletion rolls back
with 409 while they exist. Logs, notifications and response-action retention
remain dependencies for their service owners.

## Response codes

| Code | Meaning |
| --- | --- |
| 200 | Successful login, retrieval, update, role mutation, or deletion |
| 201 | Successful registration |
| 400 | Invalid input, forbidden field, no-op update, or self-deletion |
| 401 | Invalid credentials, missing/invalid/expired JWT, failed account binding, or unavailable/inactive/suspended account |
| 403 | Role/ownership permission denied; unauthorized privileged registration |
| 404 | Missing user after applicable authorization checks |
| 409 | Duplicate identity, protected reference, existing role assignment, or final-administrator safeguard |

Handled errors retain the existing error JSON property:
`{"error": "meaningful description"}`. The assignment's error-wrapper example
is illustrative; changing the established response wrapper is unnecessary.

## Migration and tests

The backup-first migration adds only missing created_at/last_login_at columns
and unique lower(username)/lower(email) indexes. It refuses conflicting legacy
identities and unexpected index definitions rather than rewriting accounts.
Each actual schema change is preceded by a consistent SQLite backup under
instance/backups. Repeating a compatible migration performs no writes.

```powershell
.\.venv\Scripts\python.exe migrations\user_identity_migration.py --dry-run
.\.venv\Scripts\python.exe migrations\user_identity_migration.py
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m flask --app app run --host 127.0.0.1 --port 5000
```

Use --database with an explicit existing file if needed. Restart the intended
backend after migration. Never reset the database or run seed/password-reset
helpers to verify this batch.

Tests use in-memory SQLite and temporary migration files. They cover all
eleven Service 1 method/path combinations, four-role permission boundaries,
JWT failures, both disabled statuses, registration escalation, validation,
dates, roles, administrator retention, ownership/history protection,
case-insensitive database uniqueness, rollback, backups, concurrent administrator
self-demotions, rejected refresh tokens, and account-ID reuse.
Existing Asset tests run as regressions. Actual results are in the checklist;
no measured coverage percentage is claimed without a coverage run.

## Postman and evidence

The single canonical Desktop collection for this batch is
postman/imports/User-Management.postman_collection.json. Its blank environment
is postman/imports/User-Management.local.example.postman_environment.json.
Older YAML files remain untouched legacy artifacts.

Follow docs/user-management-postman-handoff.md for the concise 27-request order,
bodies, screenshot IDs/captions, and database evidence. On the prepared local
machine, import instance/postman/User-Management.ready.local.postman_environment.json
and select Service 1 - Ready Local (PRIVATE). Local setup provisions one new
disposable administrator after a backup; existing accounts are not reset.
The populated environment and setup helper stay ignored under instance/.
The exported example remains blank and credential-free. Two disposable employee accounts are created;
the primary employee and its same JWT are reused through Analyst, Auditor, and
Employee role phases. Tokens/IDs are captured automatically. Never export a
filled environment or reveal credentials/JWTs in screenshots. Repetitive edge
cases remain covered by the previous 445 passing local tests; they were not
rerun for this collection-only simplification. Pytest files and outputs are
local verification material and are excluded from future staging/commits.

## Dependency on Security Audit Logging Service 5

Successful/failed login, user creation/deletion, role changes, unauthorized
access, and profile changes now generate atomic local AuditLog entries through
Service 5's shared writer, verified in isolated tests. Its backup-first main
migration and server restart completed after explicit student approval.
Retained AuditLog.user_id references safely block account deletion with 409;
no audit records are cascaded or rewritten. Anonymous failures have null actors.

Future HTTP event contract for owner coordination: event_id (idempotency key),
UTC timestamp, actor_user_id (nullable for anonymous/unknown identity), action,
description, severity, related_service, outcome, target_user_id, and a
sanitized field diff when appropriate. Never include passwords, hashes, JWTs,
or secrets. The owning team must agree on endpoint, service authentication,
delivery retries and retention for independent-service HTTP integration.
Local audit writing is implemented, but remote API delivery is not claimed.
