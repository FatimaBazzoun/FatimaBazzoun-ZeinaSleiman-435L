# Service Postman collections

These numbered folders are the reviewed, shareable **Postman Collection v2.1 JSON** exports. Each contains exactly one service collection and its adjacent credential-free example environment. Legacy `imports/`, YAML collections and environments are preserved for compatibility; do not mix old and new collection revisions during a run.

## Import and run

1. Start/use the existing backend at `http://127.0.0.1:5000`. Do not restart it during screenshots. See [system reference](../docs/database-and-system-reference.md#configuration-and-startup) for startup and required local `JWT_SECRET_KEY`; the JWT secret does **not** go into Postman.
2. Import the desired service's collection JSON and adjacent example environment JSON.
3. Select the imported environment. For this laptop's already-prepared credentials/setup, you can instead import **only locally** `instance/postman/<Service>.ready.local.postman_environment.json`. These private files already exist, are ignored by Git, and must never be shared or committed.
4. Portable example environments deliberately leave passwords, tokens and account values blank. Fill required setup values **locally** using known Active accounts. No real password/token can safely be included in a Git export. Do not publish environment values to a shared workspace.
5. Use a fresh disposable run's generated usernames/names/IDs; do not point deletion or update requests at existing real records. Tokens and created IDs are captured by post-response scripts. Run prerequisite requests before evidence requests, in displayed order below.
6. Inspect Postman's Test Results and capture your own genuine evidence. A collection is allowed to contain expected failures (400/401/403/404/409); a passing assertion means the expected failure occurred, not that the request should return 200.
7. Do not use a full run to replace required before/after database screenshots. Pause before updates/deletions as needed. Use safe-column read-only database queries and hide password hashes, credentials and tokens.
8. On a second run, restart from setup with fresh generated data or carefully review the environment. Manually repeating a previously successful creation can cause duplicates; repeating a lifecycle transition can correctly return 409. Cleanup only disposable records captured by the current run.

Privileged self-registration is intentionally forbidden. The Users collection begins by logging in an **existing Administrator** so later privileged role demonstrations are legitimate. If no Administrator exists in the selected database, stop and agree on a secure backup-first provisioning step; do not bypass RBAC, reset a real password, seed the live database blindly or pretend registration grants Administrator.

Collections retain intentional prerequisite calls to other completed services (login, disposable Asset/recipient creation) when needed by the current service's evidence. They do not create future/unimplemented service collections.

## Folder index

| Service | Collection | Adjacent environment | Requests |
| --- | --- | --- | --- |
| 1. User-Management | [Collection](01-users-identity/User-Management.postman_collection.json) | [Environment](01-users-identity/User-Management.local.example.postman_environment.json) | 27 |
| 2. Asset-Management | [Collection](02-assets/Asset-Management.postman_collection.json) | [Environment](02-assets/Asset-Management.local.example.postman_environment.json) | 19 |
| 3. Incident-Management | [Collection](03-incidents/Incident-Management.postman_collection.json) | [Environment](03-incidents/Incident-Management.local.example.postman_environment.json) | 19 |
| 4. Threat-Intelligence | [Collection](04-threat-intelligence/Threat-Intelligence.postman_collection.json) | [Environment](04-threat-intelligence/Threat-Intelligence.local.example.postman_environment.json) | 19 |
| 5. Security-Audit-Logging | [Collection](05-security-audit-logging/Security-Audit-Logging.postman_collection.json) | [Environment](05-security-audit-logging/Security-Audit-Logging.local.example.postman_environment.json) | 21 |
| 6. Security-Reports | [Collection](06-security-reports/Security-Reports.postman_collection.json) | [Environment](06-security-reports/Security-Reports.local.example.postman_environment.json) | 16 |
| 7. Vulnerability-Management | [Collection](07-vulnerabilities/Vulnerability-Management.postman_collection.json) | [Environment](07-vulnerabilities/Vulnerability-Management.local.example.postman_environment.json) | 22 |
| 8. Notification-Management | [Collection](08-notifications/Notification-Management.postman_collection.json) | [Environment](08-notifications/Notification-Management.local.example.postman_environment.json) | 20 |
| 9. Security-Playbooks | [Collection](09-security-playbooks/Security-Playbooks.postman_collection.json) | [Environment](09-security-playbooks/Security-Playbooks.local.example.postman_environment.json) | 20 |

## Local setup values and execution order

All environments default `base_url` to `http://127.0.0.1:5000` (no trailing slash, no route prefix). Requests already contain the student's full-name prefix. Blank tokens and captured IDs are expected before setup. Any supplied ID must match the same selected database/account; never assume the IDs from another laptop.

- **Users:** supply admin_username/admin_password only. Setup scripts generate disposable employee/other-account credentials and unique email, and capture tokens/IDs. Preserve the role-phase request order; this collection reuses a disposable account as different roles to demonstrate boundaries.
- **Assets:** supply four role usernames/passwords plus owner_id/owner_name and new_owner_id/new_owner_name for two existing users. Owner names must match their actual full names; test IDs must not refer to unrelated users.
- **Incidents:** supply four role usernames/passwords, admin_user_id, reporter_id (Employee), analyst_id (Active Analyst), owner_name (existing asset owner). Keep the template's nonexistent_incident_id only if it is actually absent. The collection creates its own disposable Asset and Incidents.
- **Threats:** supply four role usernames/passwords. Indicator values and IDs are generated/captured.
- **Audit:** supply four role usernames/passwords plus admin_user_id and employee_user_id matching those accounts. Quiet disposable user/action values are generated/captured.
- **Reports:** supply four role usernames/passwords. It creates disposable Threat examples and genuine login activity. Aggregate totals must reflect actual sources; no fixed fake counts are expected.
- **Vulnerabilities:** supply four role usernames/passwords. It creates a disposable Asset and findings and captures IDs/timestamps.
- **Notifications:** supply admin/analyst/auditor usernames/passwords, an Active analyst_id and a locally chosen employee_password (at least eight characters) for the disposable generated recipient. The recipient username/email/ID and token are captured/generated; do not substitute a real recipient for its deletion scenario.
- **Playbooks:** supply four role usernames/passwords and analyst_id matching the Active Analyst account. Names, playbook/action IDs are generated/captured.

In all cases, password and token values stay in the selected **private local environment**. Scripts that generate disposable test passwords do not represent real account secrets in the committed template; do not share a later export containing those newly generated local credentials.

### Packaged Reports correction

The legacy Reports import predates Service 7. In this organized export, **SR-13 is now “Administrator generates vulnerability report” and expects 200**, with real aggregate-field/coherence assertions. The obsolete “missing Service 7 / 503” assertion has been removed only from the packaged copy. An actual unavailable upstream can still yield 503, but is not a successful vulnerability report. Use this new Reports collection for future runs; the old screenshots/legacy import have not been relabeled or fabricated.

### Exact request sequence (top to bottom)

The following is the exported collection order. Request IDs/descriptions and scripts are retained; logins are prerequisites rather than additional business APIs. Finish one service before moving to another; there is no requirement to repeat completed screenshots solely because these files were reorganized.

#### 1. User-Management

1. 00 - Setup and successful authentication / S1-01 Login administrator

2. 00 - Setup and successful authentication / S1-02 Register disposable employee

3. 00 - Setup and successful authentication / S1-03 Login employee using email

4. 00 - Setup and successful authentication / S1-04 Register disposable deletion target

5. 01 - Registration validation / S1-05 Reject duplicate username

6. 01 - Registration validation / S1-06 Reject missing required field

7. 01 - Registration validation / S1-07 Reject invalid email

8. 01 - Registration validation / S1-08 Reject short password

9. 01 - Registration validation / S1-09 Reject public privileged role

10. 02 - Authentication errors / S1-10 Reject incorrect password

11. 02 - Authentication errors / S1-11 Reject missing JWT

12. 03 - Update user information / S1-12 Administrator updates another user

13. 03 - Update user information / S1-13 Employee updates own profile

14. 03 - Update user information / S1-14 Reject employee update of another user

15. 03 - Update user information / S1-15 Reject duplicate email update

16. 04 - Retrieve existing user / S1-16 Employee retrieves own username

17. 05 - Roles and permissions / S1-17 Administrator views roles and permissions

18. 05 - Roles and permissions / S1-18 Administrator assigns Analyst role

19. 05 - Roles and permissions / S1-19 Analyst user-list access denied

20. 05 - Roles and permissions / S1-20 Administrator changes role to Auditor

21. 05 - Roles and permissions / S1-21 Auditor retrieves all users

22. 05 - Roles and permissions / S1-22 Auditor views user role

23. 05 - Roles and permissions / S1-23 Auditor role change denied

24. 05 - Roles and permissions / S1-24 Administrator removes elevated role

25. 06 - Delete and retrieve missing user / S1-25 Employee deletion denied

26. 06 - Delete and retrieve missing user / S1-26 Administrator deletes disposable target

27. 06 - Delete and retrieve missing user / S1-27 Nonexistent username returns 404

#### 2. Asset-Management

1. 00 - Login prepared local accounts / AM-01 Login admin

2. 00 - Login prepared local accounts / AM-02 Login analyst

3. 00 - Login prepared local accounts / AM-03 Login auditor

4. 00 - Login prepared local accounts / AM-04 Login employee

5. 01 - Create multiple assets / AM-05 Create server with owner and department

6. 01 - Create multiple assets / AM-06 Create database

7. 02 - Validation and authentication / AM-07 Reject invalid IP address

8. 03 - Retrieve and update / AM-08 Analyst retrieves existing asset before update

9. 03 - Retrieve and update / AM-09 Administrator updates all required asset fields

10. 03 - Retrieve and update / AM-10 Auditor retrieves all assets

11. 04 - Five required search criteria / AM-11 Search by name

12. 04 - Five required search criteria / AM-12 Search by type

13. 04 - Five required search criteria / AM-13 Search by IP address

14. 04 - Five required search criteria / AM-14 Search by department

15. 04 - Five required search criteria / AM-15 Search by criticality

16. 05 - Authorization deletion and retained history / AM-16 Employee deletion denied

17. 05 - Authorization deletion and retained history / AM-17 Administrator deletes disposable asset

18. 05 - Authorization deletion and retained history / AM-18 Deleted asset ID returns 404

19. 05 - Authorization deletion and retained history / AM-19 Administrator retrieves history after deletion

#### 3. Incident-Management

1. 00 - Prerequisites / IN-01 Login admin

2. 00 - Prerequisites / IN-02 Login analyst

3. 00 - Prerequisites / IN-03 Login auditor

4. 00 - Prerequisites / IN-04 Login employee

5. 00 - Prerequisites / IN-05 Create disposable affected asset

6. 01 - Create different severities / IN-06 Employee reports High incident

7. 01 - Create different severities / IN-07 Administrator reports Low incident

8. 02 - Validation and retrieval / IN-08 Reject invalid severity

9. 02 - Validation and retrieval / IN-09 Auditor retrieves all incidents

10. 02 - Validation and retrieval / IN-10 Nonexistent incident returns 404

11. 03 - Assign and investigate / IN-11 Employee assignment denied

12. 03 - Assign and investigate / IN-12 Administrator assigns Security Analyst

13. 03 - Assign and investigate / IN-13 Reject skipped Open to Closed transition

14. 03 - Assign and investigate / IN-14 Advance to Under Investigation

15. 03 - Assign and investigate / IN-15 Assigned analyst adds investigation note

16. 03 - Assign and investigate / IN-16 Retrieve incident including investigation note

17. 03 - Assign and investigate / IN-17 Advance to Mitigated

18. 03 - Assign and investigate / IN-18 Advance to Resolved

19. 03 - Assign and investigate / IN-19 Advance to Closed

#### 4. Threat-Intelligence

1. 00 - Existing role logins / TI-01 Login admin

2. 00 - Existing role logins / TI-02 Login analyst

3. 00 - Existing role logins / TI-03 Login auditor

4. 00 - Existing role logins / TI-04 Login employee

5. 01 - Add indicators and validate / TI-05 Create High IP indicator

6. 01 - Add indicators and validate / TI-06 Create Medium Domain indicator

7. 01 - Add indicators and validate / TI-07 Create Low File Hash indicator

8. 01 - Add indicators and validate / TI-08 Reject duplicate indicator

9. 01 - Add indicators and validate / TI-09 Reject invalid IP value

10. 02 - Retrieve and search / TI-10 Auditor retrieves all indicators

11. 02 - Retrieve and search / TI-11 Analyst retrieves IP before update

12. 02 - Retrieve and search / TI-12 Search by threat type

13. 02 - Retrieve and search / TI-13 Search by threat value

14. 02 - Retrieve and search / TI-14 Search by severity

15. 02 - Retrieve and search / TI-15 Search by source

16. 03 - Update and delete / TI-16 Administrator updates threat information

17. 03 - Update and delete / TI-17 Employee deletion denied

18. 03 - Update and delete / TI-18 Administrator deletes disposable IP

19. 03 - Update and delete / TI-19 Retrieve deleted indicator returns 404

#### 5. Security-Audit-Logging

1. 00 - Prerequisites / AL-01 Login admin

2. 00 - Prerequisites / AL-02 Login analyst

3. 00 - Prerequisites / AL-03 Login auditor

4. 00 - Prerequisites / AL-04 Login employee

5. 00 - Prerequisites / AL-05 Create disposable user with no personal logs

6. 01 - Create logs and validate / AL-06 Create Information log for administrator

7. 01 - Create logs and validate / AL-07 Create Warning log for employee

8. 01 - Create logs and validate / AL-08 Failed login generates automatic log

9. 01 - Create logs and validate / AL-09 Reject invalid log severity

10. 02 - Retrieve and search logs / AL-10 Auditor retrieves all logs

11. 02 - Retrieve and search logs / AL-11 Analyst retrieves specific log

12. 02 - Retrieve and search logs / AL-12 Search logs by user

13. 02 - Retrieve and search logs / AL-13 Search logs by UTC date

14. 02 - Retrieve and search logs / AL-14 Search logs by action

15. 02 - Retrieve and search logs / AL-15 Search logs by severity

16. 02 - Retrieve and search logs / AL-16 Search logs by related service

17. 02 - Retrieve and search logs / AL-17 Auditor retrieves employee logs

18. 02 - Retrieve and search logs / AL-18 Existing user with no logs returns empty array

19. 03 - Authorized and unauthorized deletion / AL-19 Employee deletion denied and logged

20. 03 - Authorized and unauthorized deletion / AL-20 Administrator deletes disposable log

21. 03 - Authorized and unauthorized deletion / AL-21 Deleted log retrieval returns 404

#### 6. Security-Reports

1. 00 - Existing role logins and disposable data / SR-01 Login admin

2. 00 - Existing role logins and disposable data / SR-02 Login auditor

3. 00 - Existing role logins and disposable data / SR-03 Login analyst

4. 00 - Existing role logins and disposable data / SR-04 Login employee

5. 00 - Existing role logins and disposable data / SR-05 Add Medium Domain for threat report

6. 00 - Existing role logins and disposable data / SR-06 Add Critical File Hash for threat report

7. 00 - Existing role logins and disposable data / SR-07 Generate failed-login activity

8. 01 - Generate reports and compare actual sources / SR-08 Administrator generates security summary

9. 01 - Generate reports and compare actual sources / SR-09 Auditor generates incident report

10. 01 - Generate reports and compare actual sources / SR-10 Administrator generates asset report

11. 01 - Generate reports and compare actual sources / SR-11 Auditor generates threat report

12. 01 - Generate reports and compare actual sources / SR-12 Auditor generates activity report

13. 02 - Vulnerability report and access-control evidence / SR-13 Administrator generates vulnerability report

14. 02 - Vulnerability report and access-control evidence / SR-14 Analyst cannot generate reports

15. 02 - Vulnerability report and access-control evidence / SR-15 Employee cannot generate reports

16. 02 - Vulnerability report and access-control evidence / SR-16 Report without JWT is rejected

#### 7. Vulnerability-Management

1. 00 - Role logins and disposable Asset / VM-01 Login admin

2. 00 - Role logins and disposable Asset / VM-02 Login analyst

3. 00 - Role logins and disposable Asset / VM-03 Login auditor

4. 00 - Role logins and disposable Asset / VM-04 Login employee

5. 00 - Role logins and disposable Asset / VM-05 Create disposable affected Asset

6. 01 - Create validate and retrieve / VM-06 Create High vulnerability

7. 01 - Create validate and retrieve / VM-07 Create Low vulnerability

8. 01 - Create validate and retrieve / VM-08 Reject invalid CVSS score

9. 01 - Create validate and retrieve / VM-09 Auditor retrieves all vulnerabilities

10. 01 - Create validate and retrieve / VM-10 Analyst retrieves finding before update

11. 02 - Search and integrity / VM-11 Search by CVE and affected Asset

12. 02 - Search and integrity / VM-12 Search by severity and status

13. 02 - Search and integrity / VM-13 Reject skipped Open to Closed transition

14. 02 - Search and integrity / VM-14 Referenced Asset deletion is safely blocked

15. 03 - Update and complete remediation lifecycle / VM-15 Analyst updates evidence and starts investigation

16. 03 - Update and complete remediation lifecycle / VM-16 Advance to In Progress

17. 03 - Update and complete remediation lifecycle / VM-17 Resolve vulnerability with actual timestamp

18. 03 - Update and complete remediation lifecycle / VM-18 Close vulnerability preserving resolution time

19. 04 - Report integration and deletion / VM-19 Auditor generates real Vulnerability report

20. 04 - Report integration and deletion / VM-20 Employee deletion denied

21. 04 - Report integration and deletion / VM-21 Administrator deletes disposable finding

22. 04 - Report integration and deletion / VM-22 Deleted finding retrieval returns 404

#### 8. Notification-Management

1. 00 - Login and disposable recipient / NT-01 Login admin

2. 00 - Login and disposable recipient / NT-02 Login analyst

3. 00 - Login and disposable recipient / NT-03 Login auditor

4. 00 - Login and disposable recipient / NT-04 Register fresh disposable employee

5. 00 - Login and disposable recipient / NT-05 Login disposable employee

6. 01 - Create and retrieve / NT-06 Retrieve empty personal notifications

7. 01 - Create and retrieve / NT-07 Create employee system notification

8. 01 - Create and retrieve / NT-08 Create analyst security notification

9. 01 - Create and retrieve / NT-09 Employee retrieves personal notifications

10. 01 - Create and retrieve / NT-10 Auditor retrieves existing unread notification

11. 02 - Validation and ownership / NT-11 Reject invalid severity

12. 02 - Validation and ownership / NT-12 Employee cannot read analyst notification

13. 03 - Mark read and search / NT-13 Employee marks own notification read

14. 03 - Mark read and search / NT-14 Auditor cannot mark notifications read

15. 03 - Mark read and search / NT-15 Analyst searches own user and type

16. 03 - Mark read and search / NT-16 Auditor searches severity and read status

17. 04 - Delete and authentication / NT-17 Employee cannot delete own notification

18. 04 - Delete and authentication / NT-18 Administrator deletes disposable notification

19. 04 - Delete and authentication / NT-19 Retrieve deleted notification returns not found

20. 04 - Delete and authentication / NT-20 Missing JWT rejected

#### 9. Security-Playbooks

1. 00 - Existing role logins / PB-01 Login admin

2. 00 - Existing role logins / PB-02 Login analyst

3. 00 - Existing role logins / PB-03 Login auditor

4. 00 - Existing role logins / PB-04 Login employee

5. 01 - Create playbooks and ordered actions / PB-05 Create High phishing playbook

6. 01 - Create playbooks and ordered actions / PB-06 Create Low malware playbook

7. 01 - Create playbooks and ordered actions / PB-07 Administrator adds step two first

8. 01 - Create playbooks and ordered actions / PB-08 Analyst adds step one

9. 02 - Retrieve and validate / PB-09 Auditor retrieves all playbooks before execution

10. 02 - Retrieve and validate / PB-10 Reject invalid playbook severity

11. 02 - Retrieve and validate / PB-11 Analyst cannot start step two early

12. 03 - Ordered execution and retained history / PB-12 Administrator assigns and starts step one

13. 03 - Ordered execution and retained history / PB-13 Analyst completes step one

14. 03 - Ordered execution and retained history / PB-14 Analyst assigns and starts step two

15. 03 - Ordered execution and retained history / PB-15 Analyst completes step two

16. 03 - Ordered execution and retained history / PB-16 Auditor retrieves completed playbook and history

17. 04 - Deletion and authentication / PB-17 Employee cannot delete playbook

18. 04 - Deletion and authentication / PB-18 Administrator deletes disposable playbook

19. 04 - Deletion and authentication / PB-19 Auditor retrieves deleted playbook

20. 04 - Deletion and authentication / PB-20 Missing JWT cannot retrieve remaining playbook

## Verification and Git scope

The packaging batch validates JSON, official v2.1 collection structure, request scripts, variable references and route correspondence. It does **not** run these collections against the live backend, collect screenshots or rerun pytest. See the accompanying delivery summary for actual structural check results.

Only these numbered export folders, this index, [api.md](../api.md) and the [database/system reference](../docs/database-and-system-reference.md) are intended for this documentation/export commit. Local ready environments, tests, logs, SQLite files/sidecars/backups, assignment Word files, secrets, venvs and unrelated modified files are excluded. No database migration or credential change is part of this batch.

