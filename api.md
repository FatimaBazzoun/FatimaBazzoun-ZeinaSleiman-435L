# API reference

Implementation snapshot: 20 October 2026. Derived from actual route handlers and serializers in `app.py` and `security_reports.py`; describes current behavior, not an invented future contract. See [database/system reference](docs/database-and-system-reference.md) and [Postman exports](postman/README.md). This documentation task did not execute requests or rerun pytest.

## Connection, authentication and common rules

- Base URL: `http://127.0.0.1:5000`. Prefix **every path below** with `/Fatima-Bazzoun-Zeina`.
- Example complete URL: `http://127.0.0.1:5000/Fatima-Bazzoun-Zeina/users/login`.
- HTTP methods matter. Login is **POST JSON**, not a browser GET. No root/health endpoint is implemented.
- Send `Accept: application/json`. For JSON bodies send `Content-Type: application/json`.
- Protected requests use `Authorization: Bearer <access_token>`. Login returns the token. Do not include angle brackets in the actual header.
- Role abbreviations: **A** Security Administrator; **S** Security Analyst; **R** Auditor; **E** Regular Employee/User. “Only” denies every other role.
- All protected operations check current account existence, Active status and current database role. Inactive/Suspended accounts cannot log in or use protected APIs.
- JWT failures: **401** missing, invalid or expired token. Role/self/assignment failures: **403**. JWTs expire after eight hours; new tokens include account binding. Legacy tokens without binding remain accepted until expiry. There is no refresh/logout API.
- Public registration permits ordinary Employees only. Existing privileged accounts must be obtained through authorized local setup/Administrator registration, not privilege escalation in self-registration.
- JSON bodies must be objects, not arrays/null/scalars. Documented write endpoints reject unknown fields; individual validation/error ordering follows source code. Do not assume unlisted query parameters are globally rejected: only search/report/mark-read handlers explicitly apply their listed query rules.
- IDs in JSON are positive integers, not strings, floats or booleans. New resource validation uses SQLite signed 64-bit bounds. User route handlers do not uniformly perform the same explicit overflow guard; use actual valid database IDs.
- Path `<int:...>` is Flask notation; replace with an integer. GET user lookup uses `<username>`, not ID. Static search routes are separate from integer-ID routes.
- Enum choices below are canonical returned spellings. Shared business choice validation trims and normalizes case; User role assignment requires the exact role spelling after trimming.
- Nonblank text is trimmed; single-line fields reject control characters; explicitly multiline descriptions/notes/messages permit normal newline/tab content.
- There is **no pagination**. List/search responses return arrays (except GET users wrapper). Empty search results are **200 []**, not 404.
- Ordinary validation errors use `{"error":"message"}`; report dependency errors also have `source`. Exact messages may vary with which check fails first. Unknown-route/unsupported-method Flask 404/405 responses are not covered by a universal JSON handler and may be HTML.
- Required audit persistence failure can return **503** and roll back a business mutation or replace an access-denial response. Notification/action-history failures likewise return explicit 503. Individual mutation handlers may return 409 for integrity conflicts. Unhandled database/infrastructure failures are not guaranteed a uniform JSON response.
- No request accepts password hashes. Safe serializers never return credentials. Keep local tokens/passwords out of exported files and screenshots.
- Creation/update/delete success may also write audit, retained history and notifications; GET/login-denial testing is not necessarily a completely read-only database exercise.

## Shared enum and format definitions

| Name | Allowed values |
| --- | --- |
| UserRole | Security Administrator; Security Analyst; Regular Employee/User; Auditor |
| AccountStatus (stored/server-managed) | Active; Inactive; Suspended |
| Severity / asset criticality | Low; Medium; High; Critical |
| AssetType | Server; Workstation; Database; Application; Network Device; Cloud Resource |
| AssetStatus | Active; Inactive; Under Maintenance |
| IncidentStatus | Open; Under Investigation; Mitigated; Resolved; Closed |
| ThreatType | IP Address; Domain; File Hash; Malware Signature; Other Indicators |
| LogSeverity | Information; Warning; Error; Critical |
| VulnerabilityStatus | Open; Under Investigation; In Progress; Resolved; Closed |
| NotificationType | Incident Assignment; Security Alert; System Notification; Threat Alert; Vulnerability Alert |
| NotificationStatus | Unread; Read |
| ActionStatus | Pending; In Progress; Completed |

Email: ASCII conventional mailbox, total ≤120, local part ≤64, no leading/trailing/repeated dots, valid domain labels and alphabetic 2–63-character final label; plus-addressing permitted. Username and email are independent. Password registration minimum eight characters, maximum 1024; no additional complexity policy is implemented. UTC output timestamps are ISO-8601 strings ending Z or null where allowed. Explicit resolution/completion input requires a timezone and bounds documented below.

## Response object dictionary

Field lists are exact public serializer names. Types: IDs/step numbers integers; cvss_score number; dates UTC strings or null; other scalar fields strings unless explicitly nullable. DB constraints and physical relationships are described separately in the database reference.

| Object | Fields |
| --- | --- |
| User | id, full_name, username, email, department, role, account_status, created_at (nullable legacy), last_login_at (nullable) |
| Asset | id, name, asset_type, ip_address, operating_system (nullable), department, department_id (nullable), owner, owner_id (nullable), location (nullable), criticality, status (legacy nullable) |
| AssetHistory | id, asset_id, action (created/updated/deleted), timestamp, user_id, changes (object) |
| Incident | id, title, description, category, severity, reporter_id, asset_id, assigned_analyst_id (nullable), status, created_at, resolved_at (nullable), notes (InvestigationNote[]) |
| InvestigationNote | id, incident_id, analyst_id (authenticated author, possibly Administrator), content, created_at |
| Threat | id, threat_type, threat_value, description, severity, source, date_added |
| AuditLog | id, user_id (nullable for internal anonymous events), action, description, timestamp, severity, related_service |
| Vulnerability | id, title, description, cve_identifier, cvss_score, severity, asset_id, discovery_source, status, created_at, resolved_at (nullable) |
| Notification | id, user_id, title, message, notification_type, severity, status, created_at, read_at (nullable) |
| Playbook | id, name, description, incident_category, severity, created_by, created_at, actions (ResponseAction[]); detail GET additionally includes action_history |
| ResponseAction | id, playbook_id, action_description, step_number, status, assigned_user_id (nullable), created_at, completed_at (nullable) |
| ActionExecutionHistory | id, action_id, playbook_id, event (CREATED/UPDATED/DELETED), user_id, timestamp, changes (object) |

Asset history changes: create `{"after": Asset}`; update `{"field":{"before":old,"after":new}}` for changed fields only; delete `{"before":Asset}`. Malformed legacy changes are returned as `{"raw":storedText}`, not discarded. Action history changes: `{"playbook":{"id":...,"name":...,"incident_category":...,"severity":...},"before":snapshotOrNull,"after":snapshotOrNull}`; snapshots are ResponseAction fields plus nullable `assigned_username`.

Example safe User response (illustrative, not a real account or executed result):

```json
{"user":{"id":123,"full_name":"Disposable Example","username":"lab_employee","email":"lab_employee@example.test","department":"IT","role":"Regular Employee/User","account_status":"Active","created_at":"2026-10-20T12:00:00Z","last_login_at":null}}
```

Common error examples: `401 {"error":"Authentication required"}`, `401 {"error":"Invalid credentials"}`, `404 {"error":"Asset not found"}`, `409 {"error":"Email already registered"}`. These are contract examples, not collected evidence.

## Complete endpoint index

There are **60 prefixed operations**. Implicit HEAD/OPTIONS are not separately counted. Every row below links to a detailed contract later in this file.

| Service | Method | Path after full prefix | Allowed roles / scope |
| --- | --- | --- | --- |
| 1 | POST | `/users/register` | Public without JWT, A, or E; S/R forbidden. Public/E may register only Regular Employee/User; A may choose any supported role. |
| 1 | POST | `/users/login` | Public; no Authorization required. |
| 1 | PUT | `/users/<int:user_id>` | A any user; E own user ID only; S/R forbidden. |
| 1 | DELETE | `/users/<int:user_id>` | A only. |
| 1 | GET | `/users` | A/R only. |
| 1 | GET | `/users/<username>` | A/R any existing account; E own username only; S forbidden. |
| 1 | GET | `/roles` | A/R only. |
| 1 | GET | `/users/<int:user_id>/role` | A/R any user; E own ID only; S forbidden. |
| 1 | POST | `/users/<int:user_id>/role` | A only. |
| 1 | PUT | `/users/<int:user_id>/role` | A only. |
| 1 | DELETE | `/users/<int:user_id>/role` | A only. |
| 2 | POST | `/assets` | A only. |
| 2 | PUT | `/assets/<int:asset_id>` | A only. |
| 2 | DELETE | `/assets/<int:asset_id>` | A only. |
| 2 | GET | `/assets` | A/R only. |
| 2 | GET | `/assets/<int:asset_id>` | A/S/R; E forbidden. |
| 2 | GET | `/assets/search` | A/S/R; E forbidden. |
| 2 | GET | `/assets/<int:asset_id>/history` | A only. |
| 3 | POST | `/incidents` | A/E; E must be reporter. |
| 3 | GET | `/incidents` | A/R only. |
| 3 | GET | `/incidents/<int:incident_id>` | A/R any; S assigned analyst only; E original reporter only. |
| 3 | PUT | `/incidents/<int:incident_id>/assign` | A only. |
| 3 | PUT | `/incidents/<int:incident_id>/status` | A or assigned S only. |
| 3 | POST | `/incidents/<int:incident_id>/notes` | A or assigned S only. |
| 4 | POST | `/threats` | A only. |
| 4 | GET | `/threats` | A/S/R. |
| 4 | GET | `/threats/search` | A/S only; current code denies R/E. |
| 4 | GET | `/threats/<int:threat_id>` | A/S/R. |
| 4 | PUT | `/threats/<int:threat_id>` | A only. |
| 4 | DELETE | `/threats/<int:threat_id>` | A only. |
| 5 | POST | `/logs` | A only. |
| 5 | GET | `/logs` | A/R only. |
| 5 | GET | `/logs/search` | A/S/R. |
| 5 | GET | `/logs/user/<int:user_id>` | A/R only. |
| 5 | GET | `/logs/<int:log_id>` | A/S/R. |
| 5 | DELETE | `/logs/<int:log_id>` | A only. |
| 6 | GET | `/reports/summary` | A/R only. |
| 6 | GET | `/reports/incidents` | A/R only. |
| 6 | GET | `/reports/assets` | A/R only. |
| 6 | GET | `/reports/threats` | A/R only. |
| 6 | GET | `/reports/vulnerabilities` | A/R only. |
| 6 | GET | `/reports/activity` | A/R only. |
| 7 | POST | `/vulnerabilities` | A only. |
| 7 | GET | `/vulnerabilities` | A/S/R. |
| 7 | GET | `/vulnerabilities/search` | A/S/R. |
| 7 | GET | `/vulnerabilities/<int:vulnerability_id>` | A/S/R. |
| 7 | PUT | `/vulnerabilities/<int:vulnerability_id>` | A/S. |
| 7 | DELETE | `/vulnerabilities/<int:vulnerability_id>` | A only. |
| 8 | POST | `/notifications` | A only. |
| 8 | GET | `/notifications/user/<int:user_id>` | A/R any existing User; S/E own User ID only. |
| 8 | GET | `/notifications/search` | A/R all recipients; S own recipient only; E forbidden. |
| 8 | GET | `/notifications/<int:notification_id>` | A/R any; S/E own only. |
| 8 | PUT | `/notifications/<int:notification_id>/read` | A any; S/E own only; R forbidden. |
| 8 | DELETE | `/notifications/<int:notification_id>` | A only. |
| 9 | POST | `/playbooks` | A only. |
| 9 | GET | `/playbooks` | A/S/R. |
| 9 | GET | `/playbooks/<int:playbook_id>` | A/S/R. |
| 9 | POST | `/playbooks/<int:playbook_id>/actions` | A/S. |
| 9 | PUT | `/actions/<int:action_id>/status` | A/S, not restricted to current assignee. |
| 9 | DELETE | `/playbooks/<int:playbook_id>` | A only. |

## Detailed endpoint contracts

All success codes below are expected contracts, not a claim that a request was executed in this documentation batch. Each protected API also has the common JWT/account/role errors above. Do not use production records for examples; fill variables locally and send numeric ID variables unquoted.

## Service 1 — Users and Identity Management

Permission catalog returned by GET roles (Service 1 only): A: users.register, users.read, users.list, users.update, users.delete, roles.read, roles.assign, roles.update, roles.remove; S: empty list; E: users.register_self, users.read_own, users.update_own, roles.read_own; R: users.read, users.list, roles.read. These labels do not replace resource/ownership checks and do not describe other services' Analyst permissions.

### POST `/Fatima-Bazzoun-Zeina/users/register`

**Access:** Public without JWT, A, or E; S/R forbidden. Public/E may register only Regular Employee/User; A may choose any supported role.

**Inputs:** JSON: all six required strings: full_name (1–100), username (3–80; ASCII letters/digits/underscore/dot/hyphen), email (valid independent address, ≤120), password (8–1024), department (1–100), role (one of four exact role strings). Nonblank profile fields; reject controls and unknown fields. Username/email uniqueness is case-insensitive; email is normalized. account_status, id, hashes and timestamps are server-owned.

**Success:** 201 {message, user_id, username, email, role, created_at, last_login_at}. New account Active; last_login_at null.

**Additional errors:** 400 malformed/missing/unsupported/invalid fields; 409 duplicate username/email; 403 disallowed caller/privileged self-registration; 401 invalid supplied JWT.

**Behavior/side effects:** Hashes the password; creates real creation timestamp and transactional audit.

Example request body (Postman variables; ID placeholders resolve to JSON numbers):

```json
{
  "full_name": "Disposable Example",
  "username": "{{run_tag}}_employee",
  "email": "{{run_tag}}_employee@example.test",
  "password": "{{employee_password}}",
  "department": "IT",
  "role": "Regular Employee/User"
}
```

### POST `/Fatima-Bazzoun-Zeina/users/login`

**Access:** Public; no Authorization required.

**Inputs:** JSON: exactly one of username or email (nonblank string ≤120), plus password (nonempty string ≤1024). Do not submit both identifier keys or unknown fields. Current lookup checks both username and email case-insensitively for the supplied identifier.

**Success:** 200 {message, access_token, role}. Token is a Bearer JWT with eight-hour expiry.

**Additional errors:** 400 invalid/missing inputs; 401 unknown account, wrong password, inactive/suspended account or unsupported stored role; 503 required audit unavailable.

**Behavior/side effects:** Updates last_login_at and records LOGIN_SUCCESS. Failed login is sanitized/audited.

Example request body (Postman variables; ID placeholders resolve to JSON numbers):

```json
{
  "username": "{{admin_username}}",
  "password": "{{admin_password}}"
}
```

### PUT `/Fatima-Bazzoun-Zeina/users/<int:user_id>`

**Access:** A any user; E own user ID only; S/R forbidden.

**Inputs:** Path user_id: existing User ID. JSON: nonempty subset full_name (1–100), email (valid ≤120), department (1–100). Reject blank/control/nonstring/unknown fields, including username, role, password, account_status, id and timestamps. Email uniqueness is case-insensitive.

**Success:** 200 {message, user: User}.

**Additional errors:** 400 invalid fields or unchanged values; 403 another employee's profile/denied role; 404 no user; 409 duplicate email.

**Behavior/side effects:** Audited profile change only; no credential or role updates.

Example request body (Postman variables; ID placeholders resolve to JSON numbers):

```json
{
  "full_name": "Disposable Example Updated",
  "email": "{{run_tag}}_updated@example.test",
  "department": "Security"
}
```

### DELETE `/Fatima-Bazzoun-Zeina/users/<int:user_id>`

**Access:** A only.

**Inputs:** Path user_id: existing User ID. No request body needed.

**Success:** 200 {message, user_id}.

**Additional errors:** 400 self-deletion; 404 no user; 409 final Active Administrator, owned assets, asset-history actor or any physical FK reference.

**Behavior/side effects:** Guarded hard deletion. No cascade into assets/history/logs/other records. Use a newly registered, never-logged-in disposable account for success evidence.

### GET `/Fatima-Bazzoun-Zeina/users`

**Access:** A/R only.

**Inputs:** No body; no documented query parameters.

**Success:** 200 {users: User[]} ordered by ID. Empty list is valid.

**Additional errors:** 403 S/E.

### GET `/Fatima-Bazzoun-Zeina/users/<username>`

**Access:** A/R any existing account; E own username only; S forbidden.

**Inputs:** Path username: account username, case-insensitive lookup. URL-encode path text. This is NOT GET by numeric user ID.

**Success:** 200 {user: User}.

**Additional errors:** 404 no such username; 403 existing other account for E or denied role.

### GET `/Fatima-Bazzoun-Zeina/roles`

**Access:** A/R only.

**Inputs:** No body; no documented query parameters.

**Success:** 200 {scope: "Users and Identity Management", roles: [{name, permissions: string[]}]}.

**Additional errors:** 403 S/E.

**Behavior/side effects:** Catalog covers Service 1 permissions only, not all service RBAC.

### GET `/Fatima-Bazzoun-Zeina/users/<int:user_id>/role`

**Access:** A/R any user; E own ID only; S forbidden.

**Inputs:** Path user_id: existing User ID.

**Success:** 200 {user_id, role, permissions: string[], scope}.

**Additional errors:** 404 no user; 403 own-account restriction/role.

### POST `/Fatima-Bazzoun-Zeina/users/<int:user_id>/role`

**Access:** A only.

**Inputs:** Path user_id. JSON: exactly {role: supported role string}, trim then exact role comparison. Assign is for a currently Regular Employee/User account.

**Success:** 200 {message, previous_role, user_id, role, permissions, scope}.

**Additional errors:** 400 invalid/no-op role; 404 no user; 409 already elevated (use PUT), final Active Administrator/concurrent-state conflict.

**Behavior/side effects:** Audit + System Notification to active Administrators.

Example request body (Postman variables; ID placeholders resolve to JSON numbers):

```json
{
  "role": "Security Analyst"
}
```

### PUT `/Fatima-Bazzoun-Zeina/users/<int:user_id>/role`

**Access:** A only.

**Inputs:** Path user_id. JSON: exactly {role: supported role string}. Replaces the single primary role; does not add a second role.

**Success:** 200 {message, previous_role, user_id, role, permissions, scope}.

**Additional errors:** 400 invalid/same role; 404 no user; 409 removing final Active Administrator or concurrent-state conflict.

**Behavior/side effects:** Current DB role is checked on future protected operations; role change is audited/notified.

Example request body (Postman variables; ID placeholders resolve to JSON numbers):

```json
{
  "role": "Auditor"
}
```

### DELETE `/Fatima-Bazzoun-Zeina/users/<int:user_id>/role`

**Access:** A only.

**Inputs:** Path user_id. Send NO body (even {} is rejected).

**Success:** 200 {message, previous_role, user_id, role: "Regular Employee/User", permissions, scope}.

**Additional errors:** 400 body present or already Employee; 404 no user; 409 final Active Administrator/concurrent-state conflict.

**Behavior/side effects:** Role removal restores ordinary Employee, never null; audit + Administrator notification.

## Service 2 — Asset Management

### POST `/Fatima-Bazzoun-Zeina/assets`

**Access:** A only.

**Inputs:** JSON required: name (1–100), asset_type (AssetType), ip_address (valid IPv4/IPv6 string), department (1–100), owner (1–100), criticality (Severity). Optional: status (AssetStatus; default Active), operating_system/location (nullable strings ≤100; blank normalized to null), owner_id (existing positive User ID or null). Text rejects controls. Enum input trimmed/case-insensitively normalized. Reject unknown/server-owned id and department_id.

**Success:** 201 {message, asset_id, asset: Asset}.

**Additional errors:** 400 required/invalid/unknown field or inconsistent owner reference.

**Behavior/side effects:** Owner text must identify explicit owner_id; otherwise an unambiguous name/username/email may auto-link. Creates/reuses Department + AssetHistory + audit.

Example request body (Postman variables; ID placeholders resolve to JSON numbers):

```json
{
  "name": "{{run_tag}} Server",
  "asset_type": "Server",
  "ip_address": "192.0.2.10",
  "operating_system": "Linux",
  "department": "IT",
  "owner": "{{asset_owner_name}}",
  "location": "Lab",
  "criticality": "High",
  "status": "Active"
}
```

### PUT `/Fatima-Bazzoun-Zeina/assets/<int:asset_id>`

**Access:** A only.

**Inputs:** Path asset_id. JSON nonempty subset of the same writable fields as POST; all supplied values validated. owner_id can be set without owner text, or explicitly null to unlink. name/type/IP/department/owner/criticality cannot be null; OS/location can be null.

**Success:** 200 {message, asset_id, asset: Asset}.

**Additional errors:** 400 invalid/unknown/no-op update; 404 no asset.

**Behavior/side effects:** Retains changed-field before/after history, real actor/time, department link and audit.

Example request body (Postman variables; ID placeholders resolve to JSON numbers):

```json
{
  "location": "Lab 2",
  "criticality": "Critical",
  "status": "Under Maintenance"
}
```

### DELETE `/Fatima-Bazzoun-Zeina/assets/<int:asset_id>`

**Access:** A only.

**Inputs:** Path asset_id. No body needed.

**Success:** 200 {message, asset_id}.

**Additional errors:** 404 no asset; 409 referenced by incidents/vulnerabilities or other FK constraints.

**Behavior/side effects:** Deletes current Asset only; retains deletion history and audit; related User/Department not deleted.

### GET `/Fatima-Bazzoun-Zeina/assets`

**Access:** A/R only.

**Inputs:** No body; no documented query parameters.

**Success:** 200 Asset[] ordered by ID.

**Additional errors:** 403 S/E.

### GET `/Fatima-Bazzoun-Zeina/assets/<int:asset_id>`

**Access:** A/S/R; E forbidden.

**Inputs:** Path asset_id.

**Success:** 200 Asset.

**Additional errors:** 404 no asset.

### GET `/Fatima-Bazzoun-Zeina/assets/search`

**Access:** A/S/R; E forbidden.

**Inputs:** Query: at least one of name, asset_type, ip_address, department, criticality. Each nonblank string ≤100; no repeats or unknown keys. Name/type/department use literal case-insensitive substring matching (type can be partial, e.g. Serv). IP normalized exact match; criticality canonical exact enum. Multiple filters combined AND. No body needed.

**Success:** 200 Asset[]; no matches gives [].

**Additional errors:** 400 no filters, unknown/repeated/blank/invalid filter.

**Behavior/side effects:** Static /search route cannot be mistaken for integer asset ID.

### GET `/Fatima-Bazzoun-Zeina/assets/<int:asset_id>/history`

**Access:** A only.

**Inputs:** Path asset_id, including ID of a deleted asset.

**Success:** 200 {asset_id, history: AssetHistory[]} ordered by timestamp/ID; existing asset with no history gives [].

**Additional errors:** 404 neither current asset nor retained history; 403 all other roles.

**Behavior/side effects:** History remains available after Asset deletion; no history modification API.

## Service 3 — Incident Management

### POST `/Fatima-Bazzoun-Zeina/incidents`

**Access:** A/E; E must be reporter.

**Inputs:** JSON: exactly title (1–200), description (1–10000, multiline), category (1–100), severity (Severity), reporter_id (positive ID of Active User), asset_id (existing Asset ID). No client status, assignee or dates.

**Success:** 201 {message, incident_id, incident: Incident}.

**Additional errors:** 400 invalid/missing fields or foreign references; 403 S/R or E reporting as someone else.

**Behavior/side effects:** Defaults Open/unassigned, real created_at, null resolved_at; audit.

Example request body (Postman variables; ID placeholders resolve to JSON numbers):

```json
{
  "title": "{{run_tag}} Suspicious activity",
  "description": "Disposable incident for manual verification.",
  "category": "Unauthorized Access",
  "severity": "High",
  "reporter_id": {{employee_user_id}},
  "asset_id": {{asset_id}}
}
```

### GET `/Fatima-Bazzoun-Zeina/incidents`

**Access:** A/R only.

**Inputs:** No body; no documented query parameters.

**Success:** 200 Incident[] ordered by ID, including notes.

**Additional errors:** 403 S/E; no list-mine/list-assigned alternative exists.

### GET `/Fatima-Bazzoun-Zeina/incidents/<int:incident_id>`

**Access:** A/R any; S assigned analyst only; E original reporter only.

**Inputs:** Path incident_id.

**Success:** 200 Incident including chronological notes.

**Additional errors:** 404 no incident; 403 ownership/assignment restriction.

### PUT `/Fatima-Bazzoun-Zeina/incidents/<int:incident_id>/assign`

**Access:** A only.

**Inputs:** Path incident_id. JSON exactly analyst_id: positive ID of an Active Security Analyst.

**Success:** 200 {message, incident_id, incident: Incident}.

**Additional errors:** 400 invalid/non-Analyst/disabled assignee; 404 no incident; 409 already assigned.

**Behavior/side effects:** Sets assignment; creates Incident Assignment notification and audit atomically.

Example request body (Postman variables; ID placeholders resolve to JSON numbers):

```json
{
  "analyst_id": {{analyst_user_id}}
}
```

### PUT `/Fatima-Bazzoun-Zeina/incidents/<int:incident_id>/status`

**Access:** A or assigned S only.

**Inputs:** Path incident_id. JSON exactly status (IncidentStatus). Only next state Open → Under Investigation → Mitigated → Resolved → Closed.

**Success:** 200 {message, incident_id, incident: Incident}.

**Additional errors:** 400 invalid field/status; 404 no incident; 403 unassigned S or other role; 409 repeat/skipped/backwards/stale transition.

**Behavior/side effects:** Server sets actual resolved_at at Resolved and retains it at Closed; audited.

Example request body (Postman variables; ID placeholders resolve to JSON numbers):

```json
{
  "status": "Under Investigation"
}
```

### POST `/Fatima-Bazzoun-Zeina/incidents/<int:incident_id>/notes`

**Access:** A or assigned S only.

**Inputs:** Path incident_id. JSON exactly content: nonblank text ≤10000, multiline permitted.

**Success:** 201 {message, incident_id, note: InvestigationNote, incident: Incident}.

**Additional errors:** 400 invalid content/fields; 404 no incident; 403 role/assignment restriction.

**Behavior/side effects:** Appends authenticated author/time; audited. Notes cannot be edited/deleted.

Example request body (Postman variables; ID placeholders resolve to JSON numbers):

```json
{
  "content": "Disposable investigation note."
}
```

## Service 4 — Threat Intelligence

### POST `/Fatima-Bazzoun-Zeina/threats`

**Access:** A only.

**Inputs:** JSON exactly threat_type (ThreatType), threat_value (1–2048; type-specific validation), description (1–10000, multiline), severity (Severity), source (1–200). IP: normalized IPv4/IPv6 without zone ID; Domain: ASCII hostname ≤253, labels ≤63, normalized lowercase and optional trailing dot removed, not a URL/IP; File Hash: hex lengths 32/40/64; Malware Signature/Other Indicators: nonblank text. Reject client date_added/id.

**Success:** 201 {message, threat_id, threat: Threat}.

**Additional errors:** 400 invalid fields/type/value; 409 existing canonical type/value pair.

**Behavior/side effects:** Audited; High/Critical create alerts active Admins/Analysts.

Example request body (Postman variables; ID placeholders resolve to JSON numbers):

```json
{
  "threat_type": "Domain",
  "threat_value": "{{run_tag}}.example.test",
  "description": "Disposable indicator, not a verified malicious domain.",
  "severity": "High",
  "source": "Manual lab input"
}
```

### GET `/Fatima-Bazzoun-Zeina/threats`

**Access:** A/S/R.

**Inputs:** No body; no documented query parameters.

**Success:** 200 Threat[] ordered by ID.

**Additional errors:** 403 E.

### GET `/Fatima-Bazzoun-Zeina/threats/search`

**Access:** A/S only; current code denies R/E.

**Inputs:** Optional query keys threat_type, threat_value, severity, source. No repeated/unknown/blank values; value ≤2048, other filters ≤200. Type and severity normalized full enum exact match; value/source literal case-insensitive substring. AND; no filters returns all.

**Success:** 200 Threat[]; no match [].

**Additional errors:** 400 invalid filters; 403 R/E.

**Behavior/side effects:** Assignment wording conflict about Auditor search is documented, not silently changed.

### GET `/Fatima-Bazzoun-Zeina/threats/<int:threat_id>`

**Access:** A/S/R.

**Inputs:** Path threat_id.

**Success:** 200 Threat.

**Additional errors:** 404 no threat; 403 E.

### PUT `/Fatima-Bazzoun-Zeina/threats/<int:threat_id>`

**Access:** A only.

**Inputs:** Path threat_id. JSON nonempty subset description (1–10000, multiline), severity (Severity), source (1–200). Indicator type/value, ID and creation date are immutable.

**Success:** 200 {message, threat_id, threat: Threat}.

**Additional errors:** 400 invalid/unknown/read-only/no-op field; 404 no threat.

**Behavior/side effects:** Audited; resulting High/Critical update alerts active Admins/Analysts.

Example request body (Postman variables; ID placeholders resolve to JSON numbers):

```json
{
  "description": "Updated disposable indicator context.",
  "severity": "Critical"
}
```

### DELETE `/Fatima-Bazzoun-Zeina/threats/<int:threat_id>`

**Access:** A only.

**Inputs:** Path threat_id. No body needed.

**Success:** 200 {message, threat_id}.

**Additional errors:** 404 no threat; 409 related-record FK conflict.

**Behavior/side effects:** Audited; no related user/asset deletion.

## Service 5 — Security Audit Logging

### POST `/Fatima-Bazzoun-Zeina/logs`

**Access:** A only.

**Inputs:** JSON exactly user_id (existing positive User ID), action (1–100), description (1–10000, multiline), severity (LogSeverity), related_service (1–100). Reject client ID/timestamp. Explicit API cannot create a null-actor log.

**Success:** 201 {message, log_id, log: AuditLog}.

**Additional errors:** 400 invalid/missing fields or actor reference.

**Behavior/side effects:** Real timestamp; non-Information entries notify active Admins: Warning→Medium, Error→High, Critical→Critical.

Example request body (Postman variables; ID placeholders resolve to JSON numbers):

```json
{
  "user_id": {{admin_user_id}},
  "action": "MANUAL_LAB_EVENT",
  "description": "Disposable explicit log example.",
  "severity": "Information",
  "related_service": "Manual Verification"
}
```

### GET `/Fatima-Bazzoun-Zeina/logs`

**Access:** A/R only.

**Inputs:** No body; no documented query parameters.

**Success:** 200 AuditLog[] ordered by timestamp/ID.

**Additional errors:** 403 S/E.

### GET `/Fatima-Bazzoun-Zeina/logs/search`

**Access:** A/S/R.

**Inputs:** Optional query: user_id (positive decimal ID, ≤19 digits/SQLite bound), action, date (real YYYY-MM-DD UTC day), severity (LogSeverity), related_service. Nonblank ≤100, no repeats/unknown. User/date/severity exact; action/service literal case-insensitive substring; AND; no filters all. Null-actor logs are included in all results but cannot be selected via a null user_id filter.

**Success:** 200 AuditLog[]; no matches [].

**Additional errors:** 400 invalid query/date/ID; 403 E.

### GET `/Fatima-Bazzoun-Zeina/logs/user/<int:user_id>`

**Access:** A/R only.

**Inputs:** Path user_id must identify existing User.

**Success:** 200 AuditLog[] ordered by timestamp/ID; user with no logs gives [].

**Additional errors:** 404 no user; 403 S/E.

### GET `/Fatima-Bazzoun-Zeina/logs/<int:log_id>`

**Access:** A/S/R.

**Inputs:** Path log_id.

**Success:** 200 AuditLog.

**Additional errors:** 404 no log; 403 E.

### DELETE `/Fatima-Bazzoun-Zeina/logs/<int:log_id>`

**Access:** A only.

**Inputs:** Path log_id. No body needed.

**Success:** 200 {message, log_id}.

**Additional errors:** 404 no log; 409 FK conflict.

**Behavior/side effects:** Deletes only selected row and writes AUDIT_LOG_DELETED. Log UPDATE is blocked by trigger; this is not an undeletable audit store.

## Service 6 — Security Reports

All reports include generated_at; no persisted report ID or Report table exists. Dictionary aggregates include every canonical enum key even at zero; recent arrays contain at most ten real source records sorted timestamp/date then ID descending. Trusted source URLs are operator configuration, not user request parameters. Summary does not include a vulnerability total (use its dedicated endpoint). Source HTTP authentication, content type, byte-size cap, shape/ID/enum/time validation and source availability are required for successful generation.

### GET `/Fatima-Bazzoun-Zeina/reports/summary`

**Access:** A/R only.

**Inputs:** No path inputs; query parameters and any request body are rejected.

**Success:** 200 {generated_at, users, assets, incidents, threats (integer totals); open_incidents (status exactly Open); critical_threats; recent_security_activities (10 latest, safe fields id/user_id/action/timestamp/severity/related_service)}. Counts are integers and enum categories include zero counts.

**Additional errors:** 400 body/query supplied; 403 S/E; 502 incompatible/invalid/unauthorized source response or redirect; 503 unavailable/timeout/unconfigured source or upstream 404/5xx. Source errors include {error, source}.

**Behavior/side effects:** HTTP sources: users, assets, incidents, threats, activity. Read-only aggregation, no Report table, no fabricated partial/zero success on failed source.

### GET `/Fatima-Bazzoun-Zeina/reports/incidents`

**Access:** A/R only.

**Inputs:** No path inputs; query parameters and any request body are rejected.

**Success:** 200 {generated_at, total_incidents; incidents_by_severity (all four keys); incidents_by_status (all five keys)}. Counts are integers and enum categories include zero counts.

**Additional errors:** 400 body/query supplied; 403 S/E; 502 incompatible/invalid/unauthorized source response or redirect; 503 unavailable/timeout/unconfigured source or upstream 404/5xx. Source errors include {error, source}.

**Behavior/side effects:** HTTP sources: incidents. Read-only aggregation, no Report table, no fabricated partial/zero success on failed source.

### GET `/Fatima-Bazzoun-Zeina/reports/assets`

**Access:** A/R only.

**Inputs:** No path inputs; query parameters and any request body are rejected.

**Success:** 200 {generated_at, total_assets; critical_assets; assets_by_type (all six type keys)}. Counts are integers and enum categories include zero counts.

**Additional errors:** 400 body/query supplied; 403 S/E; 502 incompatible/invalid/unauthorized source response or redirect; 503 unavailable/timeout/unconfigured source or upstream 404/5xx. Source errors include {error, source}.

**Behavior/side effects:** HTTP sources: assets. Read-only aggregation, no Report table, no fabricated partial/zero success on failed source.

### GET `/Fatima-Bazzoun-Zeina/reports/threats`

**Access:** A/R only.

**Inputs:** No path inputs; query parameters and any request body are rejected.

**Success:** 200 {generated_at, total_threats; threats_by_severity; threats_by_type; recent_threats (10 latest full safe Threat records)}. Counts are integers and enum categories include zero counts.

**Additional errors:** 400 body/query supplied; 403 S/E; 502 incompatible/invalid/unauthorized source response or redirect; 503 unavailable/timeout/unconfigured source or upstream 404/5xx. Source errors include {error, source}.

**Behavior/side effects:** HTTP sources: threats. Read-only aggregation, no Report table, no fabricated partial/zero success on failed source.

### GET `/Fatima-Bazzoun-Zeina/reports/vulnerabilities`

**Access:** A/R only.

**Inputs:** No path inputs; query parameters and any request body are rejected.

**Success:** 200 {generated_at, total_vulnerabilities; vulnerabilities_by_severity; vulnerabilities_by_status; critical_vulnerabilities}. Counts are integers and enum categories include zero counts.

**Additional errors:** 400 body/query supplied; 403 S/E; 502 incompatible/invalid/unauthorized source response or redirect; 503 unavailable/timeout/unconfigured source or upstream 404/5xx. Source errors include {error, source}.

**Behavior/side effects:** HTTP sources: vulnerabilities. Read-only aggregation, no Report table, no fabricated partial/zero success on failed source.

### GET `/Fatima-Bazzoun-Zeina/reports/activity`

**Access:** A/R only.

**Inputs:** No path inputs; query parameters and any request body are rejected.

**Success:** 200 {generated_at, total_user_activities (all logs including anonymous); login_attempts (LOGIN_SUCCESS + LOGIN_FAILURE); failed_login_attempts; most_performed_actions (up to 10 {action,count}, count descending then action)}. Counts are integers and enum categories include zero counts.

**Additional errors:** 400 body/query supplied; 403 S/E; 502 incompatible/invalid/unauthorized source response or redirect; 503 unavailable/timeout/unconfigured source or upstream 404/5xx. Source errors include {error, source}.

**Behavior/side effects:** HTTP sources: activity. Read-only aggregation, no Report table, no fabricated partial/zero success on failed source.

## Service 7 — Vulnerability Management

### POST `/Fatima-Bazzoun-Zeina/vulnerabilities`

**Access:** A only.

**Inputs:** JSON exactly title (1–200), description (1–10000, multiline), cve_identifier (CVE-YYYY- plus 4–19 digits; uppercase normalized), cvss_score (finite JSON number 0–10; not boolean/string), severity (Severity), asset_id (existing Asset), discovery_source (1–200). Reject id/status/dates. Same CVE may describe multiple findings; not a unique-record key.

**Success:** 201 {message, vulnerability_id, vulnerability: Vulnerability}.

**Additional errors:** 400 malformed/invalid/read-only fields or asset reference.

**Behavior/side effects:** Defaults Open; real created_at, resolved_at null; audit and High/Critical alerts.

Example request body (Postman variables; ID placeholders resolve to JSON numbers):

```json
{
  "title": "{{run_tag}} Lab finding",
  "description": "Synthetic format-valid lab finding, not a verified advisory.",
  "cve_identifier": "CVE-1900-1234",
  "cvss_score": 8.2,
  "severity": "High",
  "asset_id": {{asset_id}},
  "discovery_source": "Manual lab input"
}
```

### GET `/Fatima-Bazzoun-Zeina/vulnerabilities`

**Access:** A/S/R.

**Inputs:** No body; no documented query parameters.

**Success:** 200 Vulnerability[] ordered by ID.

**Additional errors:** 403 E.

### GET `/Fatima-Bazzoun-Zeina/vulnerabilities/search`

**Access:** A/S/R.

**Inputs:** Optional query cve_identifier, severity, asset_id, status. Nonblank nonrepeated known keys; canonical CVE, full severity/status enum, positive decimal Asset ID. Exact matches combined AND; no filters all.

**Success:** 200 Vulnerability[]; no matches [].

**Additional errors:** 400 invalid filters; 403 E.

### GET `/Fatima-Bazzoun-Zeina/vulnerabilities/<int:vulnerability_id>`

**Access:** A/S/R.

**Inputs:** Path vulnerability_id.

**Success:** 200 Vulnerability.

**Additional errors:** 404 no finding; 403 E.

### PUT `/Fatima-Bazzoun-Zeina/vulnerabilities/<int:vulnerability_id>`

**Access:** A/S.

**Inputs:** Path vulnerability_id. JSON nonempty subset description (1–10000), severity (Severity), cvss_score (finite number 0–10), status (VulnerabilityStatus), resolved_at (aware ISO-8601 string ≤64). title/CVE/asset/source/id/created_at are read-only. Strict next Open → Under Investigation → In Progress → Resolved → Closed. Supplied resolution time allowed only for resulting Resolved/Closed and bounded by creation/current UTC; null is not a resolution time.

**Success:** 200 {message, vulnerability_id, vulnerability: Vulnerability}.

**Additional errors:** 400 invalid/immutable/no-op/timestamp; 404 no finding; 409 repeated/skipped/backwards/stale status; 403 R/E.

**Behavior/side effects:** Server sets actual resolution time when omitted on resolving; closing retains it. Audited; High/Critical updates alert active Admins/Analysts.

Example request body (Postman variables; ID placeholders resolve to JSON numbers):

```json
{
  "status": "Under Investigation"
}
```

### DELETE `/Fatima-Bazzoun-Zeina/vulnerabilities/<int:vulnerability_id>`

**Access:** A only.

**Inputs:** Path vulnerability_id. No body needed.

**Success:** 200 {message, vulnerability_id}.

**Additional errors:** 404 no finding; 409 FK conflict.

**Behavior/side effects:** Audited; affected Asset and related data preserved.

## Service 8 — Notification Management

### POST `/Fatima-Bazzoun-Zeina/notifications`

**Access:** A only.

**Inputs:** JSON exactly user_id (existing User, including disabled), title (1–200), message (1–10000, multiline), notification_type (NotificationType), severity (Severity). Client id/status/timestamps forbidden.

**Success:** 201 {message, notification_id, notification: Notification}.

**Additional errors:** 400 invalid input/reference/unknown fields.

**Behavior/side effects:** Persists in-app message, defaults Unread and real created_at/read_at null; audit. No email/SMS delivery.

Example request body (Postman variables; ID placeholders resolve to JSON numbers):

```json
{
  "user_id": {{employee_user_id}},
  "title": "{{run_tag}} Lab notification",
  "message": "Disposable in-app test message.",
  "notification_type": "System Notification",
  "severity": "Low"
}
```

### GET `/Fatima-Bazzoun-Zeina/notifications/user/<int:user_id>`

**Access:** A/R any existing User; S/E own User ID only.

**Inputs:** Path user_id. No body.

**Success:** 200 Notification[] ordered by created_at/ID; no notifications gives [].

**Additional errors:** 404 existing-accessible user not found; 403 another recipient/denied scope.

### GET `/Fatima-Bazzoun-Zeina/notifications/search`

**Access:** A/R all recipients; S own recipient only; E forbidden.

**Inputs:** Optional query user_id (positive ID), notification_type, severity, status. Known nonblank nonrepeated exact-match filters, normalized enums; AND; no filters all visible. S explicit other user_id forbidden.

**Success:** 200 Notification[]; no matches [].

**Additional errors:** 400 invalid query; 403 Employee or Analyst requesting another recipient.

### GET `/Fatima-Bazzoun-Zeina/notifications/<int:notification_id>`

**Access:** A/R any; S/E own only.

**Inputs:** Path notification_id.

**Success:** 200 Notification.

**Additional errors:** 404 no notification; 403 another recipient.

### PUT `/Fatima-Bazzoun-Zeina/notifications/<int:notification_id>/read`

**Access:** A any; S/E own only; R forbidden.

**Inputs:** Path notification_id. NO query or request body (even {} rejected).

**Success:** 200 {message, notification_id, notification: Notification}.

**Additional errors:** 400 body/query; 404 no notification; 403 role/ownership restriction.

**Behavior/side effects:** First call sets actual read_at and Read with audit; repeated call preserves timestamp without duplicate audit; concurrent callers use conditional update.

### DELETE `/Fatima-Bazzoun-Zeina/notifications/<int:notification_id>`

**Access:** A only.

**Inputs:** Path notification_id. No body needed.

**Success:** 200 {message, notification_id}.

**Additional errors:** 404 no notification; 403 other roles; 409 FK conflict.

**Behavior/side effects:** Audited; recipient/User and original business object preserved.

## Service 9 — Security Playbooks and Response Automation

### POST `/Fatima-Bazzoun-Zeina/playbooks`

**Access:** A only.

**Inputs:** JSON exactly name (1–200), description (1–10000, multiline), incident_category (1–100), severity (Severity). Client creator/id/created_at/actions rejected. Category is text, not an Incident FK.

**Success:** 201 {message, playbook_id, playbook: Playbook}.

**Additional errors:** 400 invalid/missing/unsupported field.

**Behavior/side effects:** Creator from verified JWT, actual UTC created_at; audited.

Example request body (Postman variables; ID placeholders resolve to JSON numbers):

```json
{
  "name": "{{run_tag}} Response plan",
  "description": "Disposable ordered response procedure.",
  "incident_category": "Unauthorized Access",
  "severity": "High"
}
```

### GET `/Fatima-Bazzoun-Zeina/playbooks`

**Access:** A/S/R.

**Inputs:** No body; no documented query parameters.

**Success:** 200 Playbook[] ordered by ID, each with actions ordered by step_number.

**Additional errors:** 403 E.

**Behavior/side effects:** List omits execution history; detail includes it.

### GET `/Fatima-Bazzoun-Zeina/playbooks/<int:playbook_id>`

**Access:** A/S/R.

**Inputs:** Path playbook_id.

**Success:** 200 Playbook plus action_history: ActionExecutionHistory[].

**Additional errors:** 404 no current playbook; 403 E.

**Behavior/side effects:** History includes deleted action snapshots while the playbook exists. After parent deletion SQL history remains but this GET returns 404.

### POST `/Fatima-Bazzoun-Zeina/playbooks/<int:playbook_id>/actions`

**Access:** A/S.

**Inputs:** Path playbook_id. JSON exactly action_description (1–10000 multiline) and step_number (positive JSON integer within SQLite range; no bool/float/string). Steps unique within parent; gaps allowed. Client assignee/status/timestamps rejected.

**Success:** 201 {message, action_id, action: ResponseAction}.

**Additional errors:** 400 invalid fields/step; 404 no playbook; 409 duplicate step or inserting at/before an already-started frontier.

**Behavior/side effects:** Writer-lock ordering check; creates Pending/unassigned action, CREATED history and audit atomically.

Example request body (Postman variables; ID placeholders resolve to JSON numbers):

```json
{
  "action_description": "Review affected endpoint and record findings.",
  "step_number": 1
}
```

### PUT `/Fatima-Bazzoun-Zeina/actions/<int:action_id>/status`

**Access:** A/S, not restricted to current assignee.

**Inputs:** Path action_id. JSON nonempty subset status (ActionStatus), assigned_user_id (existing Active A/S User ID, or null only if resulting Pending), completed_at (aware ISO-8601 string ≤64 only if resulting Completed, bounded by creation/now). Strict next Pending → In Progress → Completed; earlier steps must all be Completed before starting. Assignment-only updates allowed; assignment required for execution. Description/order/parent/id/created_at read-only.

**Success:** 200 {message, action_id, action: ResponseAction}.

**Additional errors:** 400 invalid/no-op/read-only/timestamp/assignee; 404 no action; 409 repeat/skipped/backwards status, earlier unfinished step or concurrent-state conflict.

**Behavior/side effects:** Parent writer lock; UPDATED history + audit; changed nonnull assignee gets System Notification. Actual completion time generated when omitted.

Example request body (Postman variables; ID placeholders resolve to JSON numbers):

```json
{
  "assigned_user_id": {{analyst_user_id}},
  "status": "In Progress"
}
```

### DELETE `/Fatima-Bazzoun-Zeina/playbooks/<int:playbook_id>`

**Access:** A only.

**Inputs:** Path playbook_id. No body needed.

**Success:** 200 {message, playbook_id}.

**Additional errors:** 404 no playbook; 409 related-record conflict.

**Behavior/side effects:** Writer lock; explicit child deletion with DELETED snapshots; retained history and audit atomic. No action-history cascade, no unrelated record deletion.

## Search examples

Apply full prefix and the appropriate Bearer token:

```text
GET /Fatima-Bazzoun-Zeina/assets/search?name=Lab
GET /Fatima-Bazzoun-Zeina/assets/search?asset_type=Server
GET /Fatima-Bazzoun-Zeina/assets/search?ip_address=192.0.2.10
GET /Fatima-Bazzoun-Zeina/assets/search?department=IT&criticality=High
GET /Fatima-Bazzoun-Zeina/threats/search?threat_type=Domain&source=lab
GET /Fatima-Bazzoun-Zeina/logs/search?date=2026-10-20&action=LOGIN
GET /Fatima-Bazzoun-Zeina/vulnerabilities/search?severity=High&status=Open
GET /Fatima-Bazzoun-Zeina/notifications/search?status=Unread
```

Use Postman's Params editor for spaces and URL encoding. Dates above are examples, not a promise that matching logs exist. Names/types/sources are literal substrings, not raw SQL wildcard expressions. Asset search requires a filter; the other search APIs allow no filters.

## Existing Asset compatibility aliases

The following seven **unprefixed** registrations call the same handlers with identical security/validation. Preserve them for compatibility, but use the full-name-prefixed versions for the student's evidence. No equivalent unprefixed aliases exist for other services.

| Method | Alias |
| --- | --- |
| POST | `/assets` |
| GET | `/assets` |
| GET | `/assets/<int:asset_id>` |
| PUT | `/assets/<int:asset_id>` |
| DELETE | `/assets/<int:asset_id>` |
| GET | `/assets/search` |
| GET | `/assets/<int:asset_id>/history` |

## Configuration, deletion and execution notes

See the database/system reference for startup configuration, safe migrations, current architecture and cross-service transaction effects. Do not run migrations simply to read documentation. Never start a second server on port 5000 or point tests at the live database without reviewing configuration.

Use [postman/README.md](postman/README.md) to select a service collection and environment. Collection setup can create disposable accounts/assets and later cleanup can delete only captured disposable records. Ordinary users that have logged in may be undeletable due to retained audit FKs; never delete evidence to force the success path. Required role accounts must be Active, with credentials supplied only in a private local environment.

## Known limitations / assignment reconciliation

Current code, rather than a desired redesign, is documented here. The assignment's general Auditor search wording and Service 4-specific route interpretation need final clarification: current Auditor threat search is 403. Independent-service deployment/HTTP integration beyond Reports is not complete; shared audit/notification classes are local calls. There is no email/SMS delivery, external threat/CVE lookup, automatic host remediation, custom/multiple-role model, account-status mutation, password reset, token refresh/revocation, pagination or historical deleted-playbook API. Do not cite any of these as implemented.

The latest previously recorded full isolated test run had **3,049 passing tests**. No tests were rerun for this documentation-only batch; no coverage percentage is asserted. Packaged collection structural checks are not proof of live backend success or professor screenshot evidence.

