# Security Reports Service

Service 6 produces read-only JSON reports for Security Administrators and
Auditors. It aggregates responses from existing service APIs using HTTP;
it does not query their tables directly or create a report-storage table.
All six routes include /Fatima-Bazzoun-Zeina. This is implementation/API
documentation, not a finished assignment report or captured execution evidence.

## Endpoints and authorization

| Method and path, relative to /Fatima-Bazzoun-Zeina | Purpose |
| --- | --- |
| GET /reports/summary | Users, assets, incidents, threats, Open incidents, Critical threats, recent activity |
| GET /reports/incidents | Total incidents and counts by severity/status |
| GET /reports/assets | Total assets, Critical assets, counts by type |
| GET /reports/threats | Total threats, counts by severity/type, recent indicators |
| GET /reports/vulnerabilities | Vulnerability counts from the actual Service 7 API |
| GET /reports/activity | Audit activity totals, login attempts/failures and frequent actions |

All six allow only Active Security Administrator/Auditor accounts. Analyst and
Employee return 403; no implicit Analyst exception was invented. Existing JWT
verification and current database role/status checks apply. Missing/expired/
invalid JWTs return 401. Denials are logged by Service 5 under Security Reports.
Successful report reads do not create extra audit records or mutate source data.

No query parameters, request body, file export, date filter, scheduling, POST,
PUT or DELETE is required or added. Unexpected query/body returns 400; unsupported
methods 405. Reports never accept a caller-provided source URL or token override.

## Report responses and calculations

Successful responses are objects with actual UTC generated_at ending Z.
Known distribution categories are always present, including zero counts.
Counts come from validated source records, not constants or example responses.

- Summary: users, assets, incidents, threats, open_incidents, critical_threats,
  recent_security_activities. Open means exactly status Open; other lifecycle
  states are visible in the Incident distribution. Recent activity projects only
  id, user_id, action, timestamp, severity and related_service, never User profiles.
- Incident: total_incidents, incidents_by_severity (Low/Medium/High/Critical),
  incidents_by_status (Open/Under Investigation/Mitigated/Resolved/Closed).
- Asset: total_assets, critical_assets (exact Critical, not High), assets_by_type
  (Server/Workstation/Database/Application/Network Device/Cloud Resource).
- Threat: total_threats, threats_by_severity, threats_by_type (the five supported
  types), recent_threats containing the seven documented indicator fields.
- Vulnerability: total_vulnerabilities, vulnerabilities_by_severity,
  vulnerabilities_by_status (Open/Under Investigation/In Progress/Resolved/Closed),
  critical_vulnerabilities. The approved Service 7 batch verifies this contract
  against its real read API on an isolated database and on the activated main server.
- Activity: total_user_activities counts all stored log entries, including
  anonymous failures. login_attempts counts LOGIN_SUCCESS plus LOGIN_FAILURE;
  failed_login_attempts counts LOGIN_FAILURE. most_performed_actions contains
  action/count pairs sorted by descending count, alphabetically for ties.
  These are counts of recorded action labels, not an invented reconstruction
  of authentication history before logging existed.

Recent lists and frequent-action lists return at most ten entries. Recent dates
sort newest first, breaking equal-date ties by descending ID. Empty successful
source lists yield real zero counts/empty lists. Missing/broken sources never
silently become zero or partial-success reports. Distribution sums reconcile
with totals. Source rows with invalid/duplicate IDs, incompatible categories or
invalid dates are rejected rather than dropped from counts.

Independent sources are fetched sequentially, not under a cross-service database
transaction. Concurrent writes can change counts between calls/comparisons;
pause other mutations while capturing a report and matching SQL screenshots.
generated_at is report completion time, not a claim of an atomic system snapshot.

## HTTP integration and configuration

ReportAPIClient uses Python's standard library: no new package installation.
It sends GET/Accept JSON and the already verified caller's Bearer JWT to fixed,
operator-configured URLs. Administrator/Auditor are permitted to read all five
existing source APIs. No elevated service password or hardcoded token is used.

| Source | Default full-name API | Optional environment override |
| --- | --- | --- |
| Users | /Fatima-Bazzoun-Zeina/users | REPORT_USERS_URL |
| Assets | /Fatima-Bazzoun-Zeina/assets | REPORT_ASSETS_URL |
| Incidents | /Fatima-Bazzoun-Zeina/incidents | REPORT_INCIDENTS_URL |
| Threats | /Fatima-Bazzoun-Zeina/threats | REPORT_THREATS_URL |
| Activity | /Fatima-Bazzoun-Zeina/logs | REPORT_ACTIVITY_URL |
| Vulnerabilities | /Fatima-Bazzoun-Zeina/vulnerabilities after Service 7 activation | REPORT_VULNERABILITIES_URL |

Default base is http://127.0.0.1:5000/Fatima-Bazzoun-Zeina, configurable through
REPORT_SOURCE_BASE_URL. Per-source overrides are complete trusted endpoint URLs,
not user input. Restrict configuration access, use HTTPS for remote hosts, and
agree shared JWT validation with service owners before forwarding credentials
outside this local setup. Reject credentials/query/fragment/non-HTTP URLs.
Redirects are not followed, preventing JWT forwarding to a redirected location.
Source calls have four-second connection/read timeouts and an 8 MiB response
limit. Non-JSON, malformed JSON, incompatible shapes and non-success responses
are handled without returning raw upstream bodies, URLs or credentials.

The User endpoint returns {"users": [...]}; other current sources return arrays.
Only necessary report fields are projected. Extra upstream credential fields
are never included in report output. No database fallback hides API failures.

HTTP aggregation is now implemented for this service. The existing deployment
still hosts multiple service routes in one Flask application/shared database;
that is not a claim that every assignment service is independently deployed.
For same-server HTTP calls, keep Flask threaded or use sufficient production
workers; a single-threaded WSGI worker cannot service its own nested requests.

## Errors and unfinished vulnerability evidence

Errors retain {"error": "meaningful explanation"}; dependency errors additionally
identify source (users/assets/incidents/threats/activity/vulnerabilities).
400 invalid input; 401 JWT/account failure; 403 forbidden role; 405 unsupported
method; 502 invalid/refused/redirected source response; 503 source unavailable,
timed out or unconfigured. No report counts accompany dependency errors.

At the Service 6 commit, Service 7 was not implemented and this endpoint honestly
returned 503. The approved Service 7 batch now provides the real GET API and a
default URL under the trusted source base. Real HTTP-to-HTTP tests and the
Service 7 collection verified multiple severity/status records and matching
report/SQL values. After explicit student approval, Service 7 was safely migrated
and the main server restarted. Admin/Auditor Vulnerability API and report reads
returned 200; SQL counts and distributions matched. No business test data was
inserted in main by verification. The old Service 6 collection's SR-13 still
expects the original 503 and needs a separately approved update; use Service 7
VM-19 for the current successful report evidence.
No synthetic data or invented zero report is substituted for real records.

## Running, preservation and actual verification

Service 5 was safely activated and committed as ba0ad10. Its main migration
backup is instance/backups/security-security-audit-20261020T190449340951Z.db;
all original rows were preserved. After explicit student approval, port 5000
was restarted with Service 6 enabled. No report migration/table or account reset.
Real verification reused Admin/Auditor accounts: two normal logins updated their
last-login timestamps and generated genuine audit activity. No sample business
records were inserted/updated/deleted by these checks.

For reproducibility, start only after safely stopping an existing backend:

```powershell
# From the original project directory, after stopping the old server:
.\.venv\Scripts\python.exe -m flask --app app run --host 127.0.0.1 --port 5000 --no-reload
```

Keep the existing ignored .env, JWT_SECRET_KEY, database URL and credentials.
No REPORT_* setting is necessary for the five existing sources at default port.
Service 7 now supplies its default URL after activation; an explicit override
must point to that genuine API. No report migration is needed.

Actual full isolated pytest: **2,014 passed in 75.35s** (1,750 earlier +264 report
cases). Earlier dedicated report run: 255 passed in 24.19s before nine extra
edge-case tests. Tests exercise actual HTTP calls to a local Postman simulation,
all report roles/JWT/account states, correct aggregation, empty datasets, UTC
dates, safe projections, validation, redirect/HTML/JSON/error/unreachable/timeout
handling and the pending vulnerability dependency. No measured coverage percentage.
Pytest/stand-ins/output are local-only and are not proposed for staging.

Simulation contract fixtures match inspected existing API shapes. No signed-in
Postman workspace/owner mock was available; local fixtures were used, with
provisional Vulnerability data clearly labeled as synthetic, never report evidence.
Actual simulation request events were checked by pytest. Stand-in success does
not prove integration with the real source implementations.

One current-service v2.1 collection has 16 requests: seven prerequisites, five
successful-report scenarios, an explicit missing-Service-7 case and three
auth/role checks. Scripts compare report counts with current source API responses.
JSON conversion/lint verified 16 requests, zero errors/warnings. A temporary real
database copy was prepared, but two background-server launch attempts were blocked
by the tool safety check. **The collection was NOT executed against Flask.**
Do not claim a passed collection run or screenshots. A later approved main
restart succeeded: five reports returned 200 as both Admin and Auditor (ten real
HTTP successes), and source SQL counts/distributions plus activity totals matched.
The vulnerability dependency returned 503 as expected. Fresh full pytest before
commit: 2,014 passed in 85.95s. These checks do not execute the full 16-request
Postman collection; student manual collection verification/screenshots remain pending.
