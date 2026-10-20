# Asset Management API

Service 2 manages organizational assets that may be affected by security
incidents. The implementation retains the existing student-prefixed API and
also provides assignment-style compatibility aliases.

| Preferred student-owned URL | Compatibility alias |
| --- | --- |
| `/Fatima-Bazzoun-Zeina/assets` | `/assets` |
| `/Fatima-Bazzoun-Zeina/assets/{id}` | `/assets/{id}` |
| `/Fatima-Bazzoun-Zeina/assets/search` | `/assets/search` |

Use the prefixed URLs in the assignment screenshots because the assignment's
global rule requires the student's name in routes. The unprefixed aliases are
present only because this batch explicitly requested the listed `/assets`
routes as well.

## Authentication and authorization

Protected requests require a JWT obtained from the existing login endpoint:

```http
Authorization: Bearer <access_token>
```

The `require_asset_roles` decorator verifies the JWT, resolves the user from
the database, requires `account_status == "Active"`, then checks the user role.
Missing, malformed, and expired tokens return `401`; authenticated roles
without the needed permission return `403`.

| Operation | Administrator | Analyst | Auditor | Regular Employee/User |
| --- | --- | --- | --- | --- |
| Create asset | Yes | No | No | No |
| Update asset | Yes | No | No | No |
| Delete asset | Yes | No | No | No |
| Retrieve all assets | Yes | No | Yes | No |
| Retrieve one asset | Yes | Yes | Yes | No |
| Search assets | Yes | Yes | Yes | No |
| View asset history | Yes | No | No | No |

## Asset fields and validation

Every Asset response contains:

```json
{
  "id": 1,
  "name": "SOC Application Server",
  "asset_type": "Server",
  "ip_address": "198.51.100.10",
  "operating_system": "Ubuntu 24.04",
  "department": "Security Operations",
  "owner": "Administrator",
  "owner_id": 2,
  "location": "Data Center A",
  "criticality": "High",
  "status": "Active"
}
```

Required on creation: `name`, `asset_type`, `ip_address`, `department`,
`owner`, and `criticality`. `operating_system` and `location` are optional so
existing records and the assignment's original required POST information remain
compatible. `status` is optional on creation and defaults to `Active`.

| Field | Accepted values / rules |
| --- | --- |
| `asset_type` | `Server`, `Workstation`, `Database`, `Application`, `Network Device`, or `Cloud Resource` |
| `ip_address` | Valid IPv4 or IPv6 address |
| `criticality` | `Low`, `Medium`, `High`, or `Critical` |
| `status` | `Active`, `Inactive`, or `Under Maintenance` |
| Text fields | Non-empty strings within their database length; `operating_system` and `location` may be `null` to clear them on update |
| `owner_id` | Optional positive integer referencing an existing User, or `null` to remove the relationship |

Choices are normalized to their canonical spelling (for example, `critical`
becomes `Critical`). Invalid JSON, missing required fields, unsupported fields,
or invalid values return `400` with an `error` message.

## Ownership and future relationships

The legacy `owner` text field remains for compatibility. An optional `owner_id`
foreign key now provides the actual User relationship:

- Supplying a valid `owner_id` on create/update sets the relationship and
  returns the referenced user's full name as `owner`.
- Without `owner_id`, the service links the asset only if the supplied owner
  text uniquely matches a user's full name, username, or email.
- Ambiguous or unmatched legacy owner text remains unchanged with
  `owner_id: null`; the migration never guesses or rewrites existing records.

There is no Department, Incident, or Vulnerability database model/table in the
current project. `department` is therefore a validated Asset attribute, while
incident and vulnerability foreign-key relationships must be added by their
respective service owners when those models exist. No placeholder tables were
invented in this batch.

## APIs

### 1. Create asset

`POST /Fatima-Bazzoun-Zeina/assets`

Administrator only. Example body:

```json
{
  "name": "SOC Application Server",
  "asset_type": "Server",
  "ip_address": "198.51.100.10",
  "operating_system": "Ubuntu 24.04",
  "department": "Security Operations",
  "owner": "Administrator",
  "owner_id": 2,
  "location": "Data Center A",
  "criticality": "High",
  "status": "Active"
}
```

Success: `201` with both the legacy `asset_id` and the complete `asset` object.

### 2. Update asset

`PUT /Fatima-Bazzoun-Zeina/assets/{id}`

Administrator only. Supports every mutable Asset field except `id`, including
the assignment-required name, owner, department, criticality, and status. It
also validates type, IP address, operating system, location, and `owner_id`.

Success: `200` with `message`, `asset_id`, and the complete updated `asset`.

### 3. Delete asset

`DELETE /Fatima-Bazzoun-Zeina/assets/{id}`

Administrator only. Success: `200`. If a present or future related table
prevents deletion through a foreign key, the operation rolls back and returns
`409`; no related record is deleted as a side effect.

### 4. Retrieve all assets

`GET /Fatima-Bazzoun-Zeina/assets`

Administrator and Auditor only. Success: `200` with a JSON array of complete
Asset objects, including criticality and status.

### 5. Retrieve one asset

`GET /Fatima-Bazzoun-Zeina/assets/{id}`

Administrator, Analyst, and Auditor only. Success: `200`; unknown IDs return
`404` with `{"error": "Asset not found"}`.

### 6. Search assets

`GET /Fatima-Bazzoun-Zeina/assets/search`

Administrator, Analyst, and Auditor only. At least one of these query
parameters is required: `name`, `asset_type`, `ip_address`, `department`, or
`criticality`. Multiple supported filters may be combined. Success: `200` with
a JSON array; invalid/empty filters return `400`.

### Additional assignment support: asset history

`GET /Fatima-Bazzoun-Zeina/assets/{id}/history`

Administrator only. Creation, update, and deletion each write an immutable
record containing the action, UTC timestamp, authenticated user ID, and
before/after change data. History is intentionally not foreign-key constrained
to the Asset table, so it remains retrievable after deletion. If neither an
asset nor history exists for the ID, the endpoint returns `404`.

## Response codes

| Code | Meaning |
| --- | --- |
| `200` | Successful retrieve, search, update, delete, or history request |
| `201` | Asset creation succeeded |
| `400` | Invalid JSON, missing fields, unsupported field, invalid value, or invalid search filter |
| `401` | Missing, invalid, or expired JWT; inactive/suspended account |
| `403` | Authenticated role lacks permission |
| `404` | Asset or history target does not exist |
| `409` | A related record prevents asset deletion |

## Safe migration

Run this from the repository root before starting a database created from an
older schema:

```powershell
.\.venv\Scripts\python.exe migrations\asset_management_migration.py --dry-run
.\.venv\Scripts\python.exe migrations\asset_management_migration.py
```

The migration creates a timestamped SQLite backup under `instance/backups/`
before any schema write. It only adds missing `operating_system`, `location`,
and `owner_id` columns, verifies the owner/history indexes, and creates the
history table only if absent. It never drops or recreates a table.

For this preserved database, the completed run reported no missing columns and
created `security-asset-management-20261020T143643Z.db` as a backup.

## Automated tests

Run the full suite:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

`tests/test_asset_management.py` uses an in-memory SQLite database. It covers
create, missing fields, invalid type/IP/criticality/status, update, delete,
unauthorized delete, all retrieval/search variants, all four role boundaries,
history retention, and both route forms. It does not change `instance/security.db`.

## Postman collection and reproducible test data

The local v3 collection is in `postman/collections/asset-management`; the
credential-free environment template is
`postman/environments/Asset-Management.local.example.environment.yaml`.

Set `admin_token`, `analyst_token`, `auditor_token`, and `employee_token` in
your selected local environment after running the existing login requests.
Set `owner_id` to an existing active user ID. The collection stores only blank
secret variables, never passwords or JWT values.

Use temporary test values such as these, changing IP addresses/names if they
already exist in your database:

| Asset | Type | IP | Department | Criticality |
| --- | --- | --- | --- | --- |
| SOC Test Server | Server | `198.51.100.80` | Security Operations | High |
| SOC Test Database | Database | `198.51.100.81` | Platform | Critical |
| SOC Test Workstation | Workstation | `198.51.100.82` | Security Operations | Low |

Run the employee unauthorized-delete request before the administrator deletion
request. Use a disposable, unreferenced asset for deletion.

## Screenshot and database-evidence checklist

Do not capture these until the server and test data are stable. Every caption
should include your name, API title, and what the request demonstrates.

| Evidence | Postman request / expected status | Database evidence | Suggested caption |
| --- | --- | --- | --- |
| Create first asset | `POST .../assets`, `201` | New row with ID, name, type, IP, OS, location, owner_id, criticality, status | `Fatima Bazzoun Zeina - Create Asset - adds a server with validated criticality` |
| Create second/third asset | Two further successful `POST`s, `201` | Show all inserted rows | `Fatima Bazzoun Zeina - Create Multiple Assets - provides search test data` |
| Invalid create | Invalid type/IP/criticality/status body, `400` | Verify no new row | `Fatima Bazzoun Zeina - Create Asset Validation - rejects invalid input` |
| Update before/after | `GET .../assets/{id}` then `PUT .../assets/{id}`, `200` | Query same ID before and after; show changed criticality/status/location | `Fatima Bazzoun Zeina - Update Asset - changes status and criticality` |
| Unauthorized delete | Employee `DELETE .../assets/{id}`, `403` | Asset row remains | `Fatima Bazzoun Zeina - Unauthorized Asset Deletion - employee is denied` |
| Successful delete | Administrator `DELETE .../assets/{id}`, `200` | Asset row absent; history row remains | `Fatima Bazzoun Zeina - Delete Asset - administrator removes disposable asset` |
| Retrieve all | Admin/Auditor `GET .../assets`, `200` | Optional matching `SELECT` of all assets | `Fatima Bazzoun Zeina - Retrieve All Assets - returns criticality and status` |
| Existing/nonexistent ID | `GET .../assets/{id}`, `200`; invalid ID, `404` | Existing row only for successful lookup | `Fatima Bazzoun Zeina - Retrieve Asset - handles existing and invalid IDs` |
| Five search cases | Search by name, type, IP, department, criticality; each `200` | Show matching rows for each | `Fatima Bazzoun Zeina - Search Assets - filters by <criterion>` |
| History | Administrator `GET .../assets/{id}/history`, `200` | Show `asset_history` records | `Fatima Bazzoun Zeina - Asset History - records creation update and deletion` |

Safe read-only database commands after manual requests:

```powershell
& 'C:\msys64\ucrt64\bin\sqlite3.exe' -readonly 'instance\security.db' `
  "SELECT id, name, asset_type, ip_address, operating_system, department, owner, owner_id, location, criticality, status FROM asset ORDER BY id;"

& 'C:\msys64\ucrt64\bin\sqlite3.exe' -readonly 'instance\security.db' `
  "SELECT id, asset_id, action, timestamp, user_id, changes FROM asset_history ORDER BY id;"
```

No screenshots or live Postman execution results are claimed by this document.
