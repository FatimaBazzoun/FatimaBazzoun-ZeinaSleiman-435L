# Security Playbook and Response Automation Service

Service 9 defines ordered response procedures and tracks execution, assignment
and completion. It does not execute shell commands, isolate hosts, send network
traffic or invent automatic remediation beyond the Sprint 1 specification.
All owned paths begin `/Fatima-Bazzoun-Zeina`; existing APIs remain unchanged.
This documents the contract, not a finished student report or screenshots.

## Six required APIs and permissions

| Method/path | Administrator | Analyst | Auditor | Employee |
| --- | --- | --- | --- | --- |
| POST /playbooks | Yes | No | No | No |
| GET /playbooks | Yes | Yes | Yes | No |
| GET /playbooks/{id} | Yes | Yes | Yes | No |
| POST /playbooks/{id}/actions | Yes | Yes | No | No |
| PUT /actions/{id}/status | Yes | Yes | No | No |
| DELETE /playbooks/{id} | Yes | No | No | No |

Current Active JWT account/current DB role is checked. The assignment permits
Analysts to add/update actions; its shorter API description does not override
that explicit matrix. Unlike Incident Management, no assigned-Analyst-only
restriction is invented for these endpoints. Auditors are read-only; Employees
have no access. All permission violations are recorded by existing audit logic.

## Bodies and response shapes

Create a playbook (illustrative input, not execution evidence):

```json
{"name":"Disposable response exercise","description":"Local workflow verification only.","incident_category":"Phishing","severity":"High"}
```

Exactly name, description, incident_category, severity are required. Nonempty
name <=200, category <=100, description <=10,000; ordinary multiline description
allowed, unsafe controls rejected. Severity is Low/Medium/High/Critical,
case-normalized. Creator ID and UTC created_at come from the authenticated
request, not client values. No unrequested global name/category uniqueness rule.
201 response: message, playbook_id, playbook. Playbook fields: id, name,
description, incident_category, severity, created_by, created_at and actions.

Add an action:

```json
{"action_description":"Review the disposable exercise evidence.","step_number":1}
```

Exactly action_description and step_number required. Nonempty description
<=10,000; step is a positive SQLite-range JSON integer, not bool/float/string.
Steps are unique within a playbook; gaps are permitted, not an invented
contiguous-number rule. Returned actions are always sorted by step_number.
New actions start Pending, assigned_user_id=null, completed_at=null, actual
UTC created_at. Client-supplied IDs/status/assignee/timestamps are rejected here.
201 response: message, action_id, action. Eight Action fields: id, playbook_id,
action_description, step_number, status, assigned_user_id, completed_at,
created_at. Creation time supports completion-date bounds.

Update an action with a nonempty subset of status, assigned_user_id, completed_at:

```json
{"assigned_user_id":1,"status":"In Progress"}
```

Use a real Active Administrator/Analyst ID, not the illustrative number.
Employees/Auditors cannot execute Playbook APIs, so they cannot be assigned as
executors. Pending actions may be unassigned/null; In Progress/Completed require
an assigned staff User. An assignment-only update is allowed. Reassignment is
recorded in immutable snapshots; completed actions cannot revert status.

Lifecycle is strictly Pending -> In Progress -> Completed. Skip/backward/repeat
transitions return 409, unknown status 400. All lower-numbered steps must be
Completed before a later step starts. No earlier step may be inserted before
an already-started/completed step. An SQLite writer lock is acquired on the
existing Playbook row before reading/mutating order/state, so concurrent API
writers cannot start a later step past an unfinished one or bypass uniqueness.
There is no arbitrary contiguous-number or single-Analyst-only constraint.

Completion defaults to actual UTC on Completed. Because the assignment permits
completion-date updates, an explicit completed_at correction is allowed only
for a resulting Completed action, with timezone, between action creation and
now. Future/pre-creation/naive/null/unresolved dates are rejected. Corrections
append history rather than rewriting prior snapshots. Unchanged updates return
400. Description/order/parent/creator/ID/creation date are read-only via PUT.
200 response: message, action_id, action. No credentials are returned.

GET-all returns a Playbook array with ordered actions. GET-specific additionally
returns action_history ordered by history ID, containing real events, actor,
timestamp and before/after snapshots. An empty collection is []/200; missing
or out-of-range Playbook/Action IDs return 404. No extra History API is invented.

DELETE returns 200 message/playbook_id. Administrator deletes child actions
explicitly and then the target Playbook in one transaction; retained action
history receives DELETED snapshots. No unrelated Users, Assets, Incidents,
Notifications or security logs are cascaded/deleted. GET deleted parent is 404;
its history remains inspectable in SQLite, not through a new unrequested route.

Errors retain `{"error":"meaningful explanation"}`: 400 invalid JSON/fields/
choice/assignee/date/no-op; 401 missing/invalid/expired JWT or disabled account;
403 role; 404 missing record; 409 duplicate step/order/lifecycle/restrictive
reference; 503 required execution-history/notification/audit storage unavailable.

## Tables, evidence retention and integrations

Playbook: integer AUTOINCREMENT id, name, description, incident_category,
severity, created_by -> User.id RESTRICT, created_at. One User creates many
Playbooks. ResponseAction: integer AUTOINCREMENT id, required playbook_id ->
Playbook.id RESTRICT, action_description, step_number, status, optional
assigned_user_id -> User.id RESTRICT, created_at, completed_at. One Playbook
has many ordered actions; one staff User may be assigned many actions. A
referenced User cannot be deleted silently; existing User deletion returns 409.

ActionExecutionHistory is supporting storage required to preserve execution
history: AUTOINCREMENT id, action_id, playbook_id, event, user_id -> User.id
RESTRICT, timestamp, changes JSON. Action/Playbook IDs intentionally have no
FK because their evidence must survive deletion. IDs are never reused. Changes
contain Playbook context and safe before/after Action snapshots, including the
assigned username for durable attribution, not password hashes/tokens.
CREATED/UPDATED/DELETED events use actual authenticated actor/UTC. SQL triggers
reject UPDATE/DELETE of history. There is no edit/purge-history endpoint.

Database CHECKs protect severity, positive steps, statuses, assignment and
completion coherence/date bounds; per-Playbook unique step protects duplicates.
Service checks add role/account validation and ordered API execution.
Business change, action history, assignment notification and audit commit or
roll back together. Assignment changes create a System Notification for the
new Active staff assignee (not an Incident Assignment, which means Incidents).
Audit actions: PLAYBOOK_CREATED, RESPONSE_ACTION_CREATED/UPDATED,
PLAYBOOK_DELETED; denied requests use sanitized UNAUTHORIZED_ACCESS.

This remains the existing shared Flask/SQLite architecture. Local relational
User validation, history/audit and NotificationService calls are not claimed
independent HTTP delivery. Fully independent deployment/API integration is a
separate known architecture gap; no service credential or provider is invented.

## Migration and verification

`migrations/security_playbooks_migration.py` adds eleven statements: three
tables, six indexes and two history-immutability triggers. Backup first; no old
table rebuild/row reset. It refuses missing prerequisites, existing FK problems,
incompatible tables/constraints/unique steps/indexes/triggers, checks integrity
and FKs, rolls back failed DDL, and is idempotent for a compatible schema.
After the successful dry-run, main activation completed with explicit student
approval. All eleven statements applied with backup:
`instance/backups/security-security-playbooks-20261020T201917527247Z.db`.
Every previous row was identical after migration: 20 Users, 7 Assets, 6 Asset
history entries, 7 Departments, 2 Incidents, 1 Note, 4 Threats, 56 Audit logs,
1 Vulnerability and 1 Notification. Backup equality, integrity and FK checks
passed. No test Playbooks/actions/history were copied from isolated tests.
Port 5000 now serves Service 9 with reload disabled.

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe migrations\security_playbooks_migration.py --database instance/security.db --dry-run
# Only after pausing screenshots and approving activation:
.\.venv\Scripts\python.exe migrations\security_playbooks_migration.py --database instance/security.db
# Stop the verified old Flask process before starting a replacement:
.\.venv\Scripts\python.exe -m flask --app app run --host 127.0.0.1 --port 5000 --no-reload
```

Keep the existing ignored .env / JWT_SECRET_KEY/database configuration/passwords.
Never use create_all/reset against main as a replacement for the reviewed migration.

Actual final isolated full pytest: **3,049 passed in 115.50s**, including all
2,699 prior tests plus **350 new Service 9/migration cases**. Initial dedicated
run: 340 passed in 14.82s before ten additional focused cases. Covers all six
APIs/four roles, JWT/account-state matrices, required/invalid/immutable inputs,
all nine lifecycle pairs, timestamps/corrections, ordering, uniqueness per
parent, staff assignment, retained immutable history/non-reused IDs, foreign
references, injection-as-data, three real concurrent SQLite writer scenarios,
and injected business/history/notification/audit failures with rollback.
Migration tests compare original/backup rows, dry-run, idempotency, constraint/
trigger/index compatibility/refusal, rollback, FK/integrity and ORM schema.
No measured coverage percentage. Pytest remains local-only and is not staged.

Exactly one current-service v2.1 collection:
`postman/imports/Security-Playbooks.postman_collection.json`.
Portable credential-free template:
`postman/imports/Security-Playbooks.local.example.postman_environment.json`.
PRIVATE ready environment:
`instance/postman/Security-Playbooks.ready.local.postman_environment.json`.
All four existing account credentials were verified read-only, never reset.
Runtime JWTs/IDs capture from actual responses; unique disposable names and
captured-ID guards protect real records. Private JSON contains literal secrets
despite UI masking and must never be shared/staged.

After activation select **Service 9 - Ready Local (PRIVATE)**; run PB-01 through
PB-20 in order. **20 requests = four role-login prerequisites +16 evidence
scenarios**, covering two creates, two ordered actions, before-state GET-all,
invalid severity, premature-step rejection, four workflow transitions, full
after-state/history GET-specific, denied/allowed deletion, missing ID and JWT.
Existing GETs double as before/after evidence to avoid redundant requests.

Actual isolated real-Flask collection run: **20 HTTP requests, 80 assertions,
zero failures, exit 0**. A temporary main-database copy received the additive
migration, then a random-port threaded server ran and shut down automatically.
Post-run SQL verified one retained secondary Playbook, two removed primary
actions, eight retained history rows including two DELETED snapshots, valid
integrity/FKs. No live business records were changed by verification. Conversion/
lint: **20 scanned, zero errors/warnings**. These are not claimed student Desktop
execution/screenshots. The shared local handoff maps exact requests, bodies,
expected responses, figures/captions and required SQL evidence.

Main verification used actual role logins and read-only Playbook requests:
Admin/Analyst/Auditor GET-all returned 200 with SQL-matching counts; Employee
returned 403; missing JWT returned 401. No sample business records were changed.
Four normal logins updated last-login timestamps and appended genuine audit
events, and the two rejected reads generated actual permission/authentication logs.
Fresh full isolated pytest before the approved commit: **3,049 passed in 134.67s**.

Commit scope is app.py, this API Markdown and security_playbooks_migration.py
only; no tests/Postman/helpers/private artifacts. All nine standalone service
implementations now exist. Independent deployment/API event delivery, the
Threat Auditor-search wording clarification, obsolete Report SR-13 assertion,
genuine team ownership/contributions and student report/diagram/screenshot/
submission evidence remain separate requirements, not declared complete here.
