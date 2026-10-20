# Incident Management Service

## Purpose and assignment scope

Service 3 manages reported security incidents, analyst assignment, investigation
notes and the required lifecycle. This document describes the actual contract;
it is not a finished report or a claim that student screenshots were captured.
No Incident delete/search/general-update API was added because the assignment
does not require one. All owned URLs include /Fatima-Bazzoun-Zeina.

## Required APIs and permissions

Paths below are relative to /Fatima-Bazzoun-Zeina.

| API | Method and path | Allowed access | Successful response |
| --- | --- | --- | --- |
| Create incident | POST /incidents | Administrator; Employee reporting as themselves | 201: message, incident_id, incident |
| Retrieve all | GET /incidents | Administrator, Auditor | 200: Incident array |
| Retrieve specific | GET /incidents/{id} | Administrator/Auditor any; Analyst assigned only; Employee own reports only | 200: Incident object including notes |
| Assign analyst | PUT /incidents/{id}/assign | Administrator only | 200: message, incident_id, incident |
| Update status | PUT /incidents/{id}/status | Administrator; assigned Analyst | 200: message, incident_id, incident |
| Add investigation note | POST /incidents/{id}/notes | Administrator; assigned Analyst | 201: message, incident_id, note, incident |

JWT Bearer authentication resolves the current User and requires Active status.
Current database role and record ownership/assignment are checked on each
request, not trusted from client-supplied role claims. Reassignment changes
which analyst can retrieve/update/note the record immediately. Auditors cannot
mutate incidents. Employees cannot list organizational incidents, assign them,
change status or add investigation notes.

The Service 3-specific matrix permits GET-all only for Administrator/Auditor.
Analyst/Employee access is provided through authorized GET-specific, not an
invented extra listing endpoint. Administrator access to notes follows the
explicit Service 3 matrix, even though the note author field is named analyst_id.

## Requests and validation

POST requires exactly title, description, category, severity, reporter_id and
asset_id. Status starts Open; assigned_analyst_id and resolved_at start null.
Creation time is the actual server UTC time. Caller-supplied status, dates,
assignment, IDs and notes are rejected, not silently ignored.

Illustrative request, not captured evidence:

```json
{
  "title": "Suspicious account access",
  "description": "Disposable test incident for API verification.",
  "category": "Account Compromise",
  "severity": "High",
  "reporter_id": 5,
  "asset_id": 2
}
```

Use actual IDs in your own database, not those illustrative numbers.
reporter_id must identify an existing Active User. Employees must use their own
authenticated ID; an Administrator may identify an existing active reporter.
asset_id must reference an existing Asset. Incident JSON includes its ID only,
not confidential embedded Asset or User profile/credential data.

Severity supports Low, Medium, High, Critical, normalized to canonical spelling.
Category is required free text: the assignment supplies examples, not a fixed
category enumeration. Title/category cannot contain control characters.
Description and notes support ordinary multiline text, but reject NUL/unsafe
control characters. Implementation limits are 200 title characters, 100
category characters, and 10,000 description/note characters.
IDs must be positive SQLite-range integers, never strings, booleans or floats.

Assignment body:

```json
{"analyst_id": 3}
```

The incident must exist and the target must be an Active Security Analyst.
Assigning the same analyst again returns 409. This changes only the assignment,
not the lifecycle status. Service 5 now supplies an atomic local assignment
audit entry; activation and independent HTTP integration are qualified below.

Status body:

```json
{"status": "Under Investigation"}
```

Only the next step is permitted:

```text
Open -> Under Investigation -> Mitigated -> Resolved -> Closed
```

Skipped, backward, repeated and post-Closed transitions return 409. Unsupported
status values return 400. An atomic conditional UPDATE checks the old status
and analyst assignment so concurrent requests cannot skip the lifecycle.
resolved_at is set on the actual transition to Resolved and preserved on Closed.
The explicit status endpoint permissions apply to all four forward transitions.

Notes body:

```json
{"content": "Recorded test evidence; no production response actions executed."}
```

The route supplies incident_id and JWT supplies analyst_id (the authenticated
author, including an authorized administrator). Clients cannot spoof author,
date or IDs. Notes are appended and returned in created_at/id order by
GET-specific; no separate note edit/delete endpoint is required.

## Returned JSON and errors

Every Incident object contains id, title, description, category, severity,
reporter_id, asset_id, assigned_analyst_id, status, created_at, resolved_at,
notes. UTC dates end in Z; unresolved dates are null. Each note contains id,
incident_id, analyst_id, content and created_at. Passwords/hashes are absent.

| HTTP | Meaning |
| --- | --- |
| 200 / 201 | Successful retrieval/mutation / creation |
| 400 | Invalid/missing/unsupported input, unknown referenced User/Asset, invalid analyst role/status |
| 401 | JWT/account failure, including expired/invalid/refresh token or disabled account |
| 403 | Endpoint role or own/assigned-record permission denied |
| 404 | Incident does not exist; also used for out-of-range resource IDs |
| 409 | Invalid lifecycle/no-op assignment or integrity/concurrent-state conflict |

Handled errors retain the existing {"error": "meaningful description"} format.
Mutations roll back on integrity errors. Invalid requests do not write partial
incidents, assignments, status changes or notes.

## Tables, relationships and preservation

Incident has reporter_id -> User.id, assigned_analyst_id -> User.id and
asset_id -> Asset.id. InvestigationNote has incident_id -> Incident.id and
analyst_id -> User.id. All use ON DELETE RESTRICT, not cascading deletion.
One User can report/receive many incidents; one Asset can have many incidents;
one Incident can have many notes. ORM back-references expose these relationships.

Existing User deletion now safely returns 409 for incident/note references.
Existing Asset deletion returns 409 while referenced by an Incident, rolling
back the queued deletion history too. No unrelated records are deleted or
references silently nulled, including when ORM collections are loaded.

The additive migration creates only incident, investigation_note and five
indexes. It backs up first, refuses incompatible existing tables/indexes and
existing FK violations, supports read-only dry-run, and makes no writes when
already compatible. No existing table, account or credential is recreated.

Actual main-database backup:
instance/backups/security-incident-management-20261020T182046622368Z.db.
Verification against that backup preserved every original row: 15 users,
five assets, four AssetHistory entries and five departments. Integrity check
was ok; FK check empty. New Incident/Note tables were empty after migration.
No test users or incidents were added to the live database by verification.

## Running and verified results

Services 1, 2 and 3 share the original main branch/app and existing database.
The backend is running at http://127.0.0.1:5000. Start it only if stopped:

```powershell
.\.venv\Scripts\python.exe migrations\incident_management_migration.py --database instance/security.db --dry-run
.\.venv\Scripts\python.exe -m flask --app app run --host 127.0.0.1 --port 5000 --no-reload
```

Actual isolated suite: 1,145 passed in 34.61s (previous 791 plus 354 new
Incident/migration cases). This covers all six APIs, all roles, own/assigned
scope, JWT/account failures, required fields/types/lengths, all status pairs,
concurrent status progression, notes, protected references, complete rollback,
safe backups/idempotency/refusal, and User/Asset regressions.
No coverage percentage is claimed. Pytest remains local, not Git material.

One Incident Postman JSON collection has 19 requests: five prerequisites and
14 distinct evidence requests. Its isolated run passed 19 requests and 79
assertions, zero failures. Prerequisites reuse four prepared role accounts and
create one disposable affected Asset. The note-retrieval request doubles as
existing-incident retrieval. Repetitive cases remain in pytest, not screenshots.
Actual student Desktop screenshots remain pending; none were generated.

## Remaining integration requirements

Service 5 now records Incident creation, analyst assignment, status progression,
notes and permission violations through its local shared writer, verified in
isolated tests. Mutations and their audit entries commit/roll back together.
Activation on main completed after explicit approval to migrate/restart.
Independent HTTP delivery remains pending endpoint/credentials/retry coordination;
no remote delivery or historical backfilled event is claimed.

Incident/User/Asset relationships are implemented through the preserved local
database. The assignment's independent-services/API-call architecture remains
pending the agreed integration stage. No unrelated service or future-service
collection was implemented. Standalone API tests do not close these dependencies.
