# Notification and Alert Management Service

Service 8 stores in-app deliveries, recipient history and actual read timestamps.
It does not send email/SMS or claim an external provider delivered a message.
All paths below start `/Fatima-Bazzoun-Zeina`. This is API documentation, not a
completed assignment report or student execution evidence.

## Contract and permissions

| Method/path | Administrator | Analyst | Employee | Auditor |
| --- | --- | --- | --- | --- |
| POST /notifications | Yes | No | No | No |
| GET /notifications/user/{user_id} | Any user | Own only | Own only | Any user |
| GET /notifications/{id} | Any | Own only | Own only | Any |
| PUT /notifications/{id}/read | Any | Own only | Own only | No |
| GET /notifications/search | Any | Own only | No | Any |
| DELETE /notifications/{id} | Yes | No | No | No |

JWT validation resolves the current Active account and its current DB role.
Untrusted service headers do not bypass it. Analyst/Employee access is scoped
by recipient, not merely endpoint role; search is also implicitly scoped for
Analysts. An explicit search for someone else's recipient returns 403. Auditor
read-only access does not allow marking read. Static search/user routes cannot
collide with integer IDs. Existing service paths are preserved.

POST requires exactly these five fields (illustrative example, not evidence):

```json
{
  "user_id": 1,
  "title": "Disposable alert",
  "message": "Demonstration notification, not a real security finding.",
  "notification_type": "System Notification",
  "severity": "Medium"
}
```

Use an actual disposable recipient ID. User IDs must be positive SQLite-range
JSON integers referencing an existing User; bool/float/string/null are rejected.
Inactive recipients may retain/receive history but cannot authenticate/read it.
Title is nonempty text up to 200 characters; message up to 10,000 characters
allows ordinary multiline content but rejects unsafe controls. Empty/nonobject/
malformed JSON, missing/unknown fields and read-only IDs/status/dates return 400.

Types: Incident Assignment, Security Alert, System Notification, Threat Alert,
Vulnerability Alert. Severity: Low, Medium, High, Critical. Choices normalize
case/outer whitespace. No unrequested duplicate-notification restriction.

Created records start Unread, actual UTC created_at, null read_at. POST returns
201 with message, notification_id, notification. The notification object has
exactly nine public fields: id, user_id, title, message, notification_type,
severity, status, created_at, read_at. No password/hash/token or nested User data.
Dates serialize ISO UTC with Z. GET-specific returns one object; user/search
GETs return arrays ordered by creation time then ID. An existing user with no
notifications returns []/200; an unknown user/finding returns 404.

PUT-read accepts no request body/query. It atomically changes Unread to Read and
records actual UTC read_at. Repeating it returns 200 with the original read_at,
not a new timestamp or duplicate success audit. The response has message,
notification_id and notification. No API resets Read to Unread or edits history.

Search supports user_id, notification_type, severity, status. Exact filters
combine with AND; valid no-match returns []/200. No filters returns all visible
records. Unknown/repeated/blank/invalid filters return 400. No raw SQL input.
DELETE returns 200 with message/notification_id; only the target notification is
removed. Missing/deleted IDs return 404; no unrelated user/assets/audit cascade.

Errors retain the existing `{"error":"meaningful explanation"}` shape:
400 validation; 401 missing/invalid/expired JWT or disabled account; 403 denied
role/recipient; 404 missing resource; 409 restrictive references; 503 required
notification/audit storage unavailable. Failed writes roll back atomically.

## Model, events and integration

Notification has nine columns above, integer PK, indexed required
user_id -> User.id ON DELETE RESTRICT, User.notifications / Notification.user.
One User can receive many notifications. CHECKs enforce type/severity/status,
Read iff read_at is present, and read_at >= created_at. User deletion returns
409 while notifications refer to it; no history is silently nulled/cascaded.

NotificationService queues generated records in the source transaction:

| Real event | Recipient | Type/condition |
| --- | --- | --- |
| Incident assigned/reassigned | Active assigned Analyst | Incident Assignment; incident severity |
| Threat created/updated | Active Administrators and Analysts | Threat Alert when resulting severity is High/Critical |
| Vulnerability created/updated | Active Administrators and Analysts | Vulnerability Alert when resulting severity is High/Critical |
| Administrator creates Warning/Error/Critical security log | Active Administrators | Security Alert; mapped Medium/High/Critical |
| User role assignment changes | Active Administrators | System Notification, Medium |

Messages contain relevant record IDs, not credentials, raw login bodies or
confidential data copied to unauthorized Employees. Lower-severity events can
be explicitly notified through authorized POST when needed. Existing old events
are not backfilled. A no-op/rejected source change produces no success notification.
Assignment/source changes, notifications and their source audit log commit or
roll back together. Manual create/read/delete produce NOTIFICATION_CREATED,
NOTIFICATION_READ, NOTIFICATION_DELETED; recipient/role denials produce sanitized
UNAUTHORIZED_ACCESS warnings through existing audit enforcement.

This preserves the existing shared Flask/SQLite architecture. Source hooks and
audit writer are local transaction integration, **not independent HTTP service
delivery**. The protected POST is the integration contract for separately hosted
services using a coordinated verified Administrator JWT. Independent deployments/
remote event delivery remain an explicit architecture dependency; no fake service
credential, extra outbox/queue/provider or Service 9 implementation was invented.

## Safe migration and activation

`migrations/notification_management_migration.py` backs up first and adds only
Notification and its recipient index. It requires existing User/AuditLog tables,
refuses incompatible existing objects/checks/FKs/indexes, never drops/rebuilds or
rewrites old rows, validates integrity/FKs and rolls back failed DDL. Compatible
schema is an idempotent no-op; dry-run is read-only. Main activation completed
after explicit student approval: two additive statements, no changed old rows.
Backup: `instance/backups/security-notification-management-20261020T200035699239Z.db`.
Preserved 19 Users, 7 Assets, 6 Asset-history rows, 7 Departments, 2 Incidents,
1 Note, 4 Threats, 38 Audit rows and 1 Vulnerability. Backup equality, integrity
and foreign-key checks passed. Port 5000 now runs Service 8 with reload disabled.

```powershell
.\.venv\Scripts\python.exe migrations\notification_management_migration.py --database instance/security.db --dry-run
# Only after pausing screenshots and approving activation:
.\.venv\Scripts\python.exe migrations\notification_management_migration.py --database instance/security.db
# Stop the verified old Flask process before starting a replacement:
.\.venv\Scripts\python.exe -m flask --app app run --host 127.0.0.1 --port 5000 --no-reload
```

Keep the existing ignored .env / JWT secret, database URL and credentials.
Do not run create_all against main in place of the reviewed migration.
Automated verification uses only isolated databases; student Postman execution/
screenshots will be done personally after activation.

## Actual verification and concise Postman handoff

Final full isolated pytest: **2,699 passed in 112.56s** (2,368 earlier +331 new
Notification/migration cases). Dedicated Notification suite: **331 passed in
11.60s**. Covers all six endpoints/four roles, JWT failures and disabled accounts,
recipient isolation, required/invalid/read-only fields, five types/four severity
values, empty/missing resources, all four AND search filters, real/idempotent/
concurrent read timestamps, restrictive User deletion, source assignment/
reassignment/alert thresholds/role events, source updates, and injected business/
notification/audit failures with rollback. Migration tests compare backup rows,
constraints, refusal, dry-run, idempotency and ORM compatibility. No measured
coverage percentage; pytest files remain local-only, not proposed for Git.

Exactly one current-service v2.1 collection:
`postman/imports/Notification-Management.postman_collection.json`.
Portable credential-free template:
`postman/imports/Notification-Management.local.example.postman_environment.json`.
PRIVATE ready environment:
`instance/postman/Notification-Management.ready.local.postman_environment.json`.

After activation, select **Service 8 - Ready Local (PRIVATE)** and run NT-01
through NT-20 in order. **20 requests = five setup +15 evidence scenarios**.
Setup logs in existing Admin/Analyst/Auditor, registers a fresh ordinary Employee,
then logs in that Employee. This makes empty history reproducible without
deleting real notifications. Existing credentials were verified read-only, never
reset; fresh Employee password was randomly generated into the private file.
Tokens/IDs capture automatically. Only the captured disposable notification is
deleted; secondary notification/User records are retained for evidence. Private
JSON contains literal secrets despite Postman's masked display; never share it.

Actual isolated real-Flask collection run: **20 HTTP requests, 80 assertions,
zero failures, exit 0**. Used a temporary main-database backup copy, additive
Notification migration and random-port threaded server; it shut down afterward.
Main port/database were untouched by these tests. CLI conversion/lint: **20
scanned, zero errors/warnings**; no claim of student Desktop import or screenshots.
The shared local screenshot handoff lists every request/body/expected response/
figure caption and required database evidence. Two combined searches cover all
four assignment filters. Extra exhaustive role/input cases stay in pytest rather
than inflating the manual collection. Other service collections were not modified.

After main activation, Admin and Auditor each retrieved the user-notification
and search APIs successfully (four HTTP 200 reads); counts matched SQL. Only
two normal logins updated last_login_at and appended genuine audit activity.
No sample business records were inserted, modified or deleted by verification.
Commit scope is app.py, this API Markdown and the Notification migration only;
no tests/Postman/helpers/private artifacts. Student manual screenshots remain
pending and are not represented by the isolated automated collection execution.
