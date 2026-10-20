# EECE 435L Sprint 1 — Requirements Checklist

Status values: **Complete** means implemented and covered by the current
automated tests; **Partial** means some supporting work exists but an
assignment requirement is still outstanding; **Not started** means this batch
has not implemented or audited it.

This checklist records the project state after the Users and Identity
Management and Asset Management batches. It does not treat unrelated teammate
services as complete merely because their files are present.

## Cross-cutting requirements

| Requirement | Status | Current evidence / next action |
| --- | --- | --- |
| Student-owned routes include `/Fatima-Bazzoun-Zeina` | Complete for User and Asset APIs | All User and Asset routes retain the required prefix. `/assets` aliases were additionally requested for Service 2 compatibility. |
| JWT authentication on protected operations | Complete for User and Asset APIs | `require_user_roles` and `require_asset_roles` resolve the JWT identity and reject missing, invalid, inactive, and suspended accounts. |
| Role-based authorization | Complete for implemented User and Asset APIs | The tested authorization matrices below are enforced server-side. |
| No password hashes or credentials in user responses | Complete | All new user responses use `serialize_user`; tests assert no `password_hash`. |
| Input validation and meaningful HTTP errors | Complete for implemented User and Asset APIs | JSON, fields, lengths, email/IP syntax, uniqueness, fixed values, authorization, and missing resources have specific errors. |
| Preserve SQLite records / use non-destructive schema work | Complete | The Asset migration created a timestamped backup and found no missing columns; no table was dropped or recreated. Tests use an in-memory database only. |
| Audit logging of access violations | Not started | This belongs to the Security Audit Logging service and must be integrated after ownership is agreed. |
| Postman evidence and screenshots | Pending manual verification | Importable Postman Collection v2.1 JSON files and blank local-example environments are prepared for User and Asset Management. `docs/postman-screenshot-handoff.md` maps each required capture. No live Postman request or screenshot is claimed as completed. |

## Service 1 — Users and Identity Management

| Assignment requirement | Status | Current implementation |
| --- | --- | --- |
| API 1 — `POST /users/register` | Complete (pre-existing, regression tested) | Validates required fields, email, username, password length, role, and case-insensitive username/email uniqueness. Public registration is limited to `Regular Employee/User`; privileged registration requires an active administrator JWT. Passwords are hashed. |
| API 2 — `POST /users/login` | Complete (pre-existing, regression tested) | Accepts username or email, verifies the stored password hash, returns a JWT, and rejects inactive or suspended accounts. |
| API 3 — `PUT /users/{id}` | Complete | Administrator may update any permitted profile; a regular employee may update only their own profile; analyst and auditor are denied. Only full name, email, and department are accepted. |
| API 4 — `DELETE /users/{id}` | Complete | Active administrator only. Self-deletion and deletion of the last active administrator are rejected. Assets with an actual `owner_id` reference block deletion until reassigned; no assets or histories are cascaded/deleted. |
| API 5 — `GET /users` | Complete | Administrator and auditor only; response contains safe user objects. |
| API 6 — `GET /users/{username}` | Complete | Administrator and auditor may retrieve any user; regular employee may retrieve only their own username; analyst is denied; unknown usernames return `404`. |
| Account status restriction for protected operations | Complete | User API authorization and login require `account_status == "Active"`. |
| Four assignment roles | Complete for the implemented APIs | `Security Administrator`, `Security Analyst`, `Regular Employee/User`, and `Auditor` are recognized and tested. |
| Administrators assign, update, and remove role assignments; users can view roles and permissions | Partial | Roles are stored and enforced, but dedicated role-management/view-permission endpoints have not been added in this narrowly scoped batch. |
| User creation / last-login audit fields | Partial | The preserved database may contain these columns, but the current `User` model and APIs do not expose or maintain them. |
| User-to-asset ownership relationship | Complete for existing User/Asset models | `Asset.owner_id` is restrictive and Asset create/update can assign it explicitly or from an unambiguous owner identifier. |
| Automated successful, invalid, unauthorized, status, and asset-regression tests | Complete | `tests/test_user_management.py` uses an isolated in-memory database. Latest local run on 2026-10-20: `5 passed in 12.97s`. |
| Postman Desktop collection and screenshot handoff | Complete, pending manual evidence | `postman/imports/User-Management.postman_collection.json` and its paired blank environment are valid v2.1 JSON and migrate/lint successfully. Requests must still be executed locally by the team before screenshots are captured. |

### Authorization matrix for APIs 3–6

| Role | Update user | Delete user | List users | Get user by username |
| --- | --- | --- | --- | --- |
| Security Administrator | Any permitted profile | Yes, subject to safe-reference safeguards | Yes | Any user |
| Security Analyst | No | No | No | No |
| Regular Employee/User | Own permitted profile only | No | No | Own account only |
| Auditor | No | No | Yes | Any user |

## Service 2 — Asset Management

| Assignment requirement | Status | Current implementation |
| --- | --- | --- |
| Complete Asset fields | Complete | The model and JSON serializer include ID, name, type, IP, operating system, department, owner, owner ID, location, criticality, and status. Operating system/location are optional for compatibility with the assignment's original POST required fields and existing records. |
| Valid types, criticality, status, IP, required-field validation | Complete | Create/update accept only the six specified asset types, valid IP addresses, `Low/Medium/High/Critical`, and `Active/Inactive/Under Maintenance`; unsupported/malformed input returns `400`. |
| API 1 — `POST /assets` | Complete | Administrator only; creates an asset, preserves legacy `asset_id` response compatibility, returns the full JSON object, links a verified owner where possible, and records history. |
| API 2 — `GET /assets` | Complete | Administrator/Auditor only; returns complete Asset objects. |
| API 3 — `GET /assets/{id}` | Complete | Administrator/Analyst/Auditor only; returns `404` for unknown assets. |
| API 4 — `PUT /assets/{id}` | Complete | Administrator only; validates allowed fields, returns the complete Asset, and records before/after changes. |
| API 5 — `DELETE /assets/{id}` | Complete | Administrator only; protects related data via database rollback on integrity errors and records deletion history without cascading to evidence. |
| API 6 — `GET /assets/search` | Complete | Administrator/Analyst/Auditor only; supports name, type, IP, department, and criticality filters. |
| Administrator view asset history | Complete | Additional `GET /assets/{id}/history` endpoint retains creation/update/deletion history after deletion. |
| Required authorization matrix | Complete | All four roles are covered by isolated automated tests for create, update, delete, list, retrieve, and search. |
| Owner relationship | Complete for existing User model | Optional `owner_id` validates a real User; no ambiguous legacy owner text is guessed. |
| Department relationship | Partial | The project has no Department model/table; `department` remains a validated Asset attribute. |
| Incident/vulnerability relationships | Partial | No Incident or Vulnerability model/table exists in the project, so their foreign keys are deferred to their owning services. |
| Database migration | Complete | Backup-first additive migration ran on 2026-10-20. The preserved database already had `operating_system`, `location`, `owner_id`, and `asset_history`; no columns/tables were dropped or recreated. |
| Automated test coverage | Complete | `tests/test_asset_management.py` uses an isolated in-memory SQLite database and covers the listed positive, invalid-input, unauthorized, retrieval, search, and history scenarios. |
| Postman collection and evidence checklist | Complete, pending manual evidence | `postman/imports/Asset-Management.postman_collection.json` and its paired blank environment are valid v2.1 JSON and migrate/lint successfully. `docs/postman-screenshot-handoff.md` lists the required evidence. Screenshots/database evidence must be captured from actual local runs by the team. |

### Authorization matrix for Asset Management

| Role | Create | Update | Delete | Retrieve all | Retrieve one | Search | History |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Security Administrator | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| Security Analyst | No | No | No | No | Yes | Yes | No |
| Auditor | No | No | No | Yes | Yes | Yes | No |
| Regular Employee/User | No | No | No | No | No | No | No |

## Other assignment services

| Service | Status in this batch |
| --- | --- |
| Asset Management | Implemented in this batch; Department, Incident, and Vulnerability relationships remain dependent on services/models that do not yet exist. |
| Incident Management | Not started / ownership not confirmed. |
| Threat Intelligence | Not started / ownership not confirmed. |
| Security Audit Logging | Not started / ownership not confirmed. |
| Security Reports | Not started / ownership not confirmed. |
| Vulnerability Management | Not started / ownership not confirmed. |
| Notification Management | Not started / ownership not confirmed. |
| Security Playbooks and Response Automation | Not started / ownership not confirmed. |

## Verification record

Run the following from the repository root after configuring the virtual
environment:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

The test file explicitly sets `SQLALCHEMY_DATABASE_URI=sqlite://` before
importing the application. It creates and drops only that process-local test
database, never `instance/security.db`.

Latest actual local result (2026-10-20): `16 passed in 8.44s`.
