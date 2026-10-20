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
| API 1 — `POST /users/register` | Complete for standalone Service 1 | Required-field/type/length/email/password validation, case-insensitive uniqueness, hashing, and four-role registration matrix are tested. Supplied Analyst/Auditor JWTs are denied even for employee creation; supplied inactive/suspended identities return 401. Public/employee registration cannot create privileged roles. |
| API 2 — `POST /users/login` | Complete for standalone Service 1 | Username OR independent email and password; eight-hour JWT, current status/role validation, generic failure, and successful-only last_login_at update. New JWTs bind to the account without exposing its hash; legacy JWTs remain compatible until expiry. |
| API 3 — `PUT /users/{id}` | Complete | Administrator may update any permitted profile; a regular employee may update only their own profile; analyst and auditor are denied. Only full name, email, and department are accepted. |
| API 4 — `DELETE /users/{id}` | Complete for existing relationships | Active administrator only; rejects self-deletion, protects the remaining administrator, blocks Asset.owner_id and AssetHistory.user_id references, and rolls back foreign-key failures. No asset/history cascade. Future service references remain dependencies. |
| API 5 — `GET /users` | Complete | Administrator and auditor only; response contains safe user objects. |
| API 6 — `GET /users/{username}` | Complete | Administrator and auditor may retrieve any user; regular employee may retrieve only their own username; analyst is denied; unknown usernames return `404`. |
| Account status restriction for protected operations | Complete | User API authorization and login require `account_status == "Active"`. |
| Four assignment roles | Complete for the implemented APIs | `Security Administrator`, `Security Analyst`, `Regular Employee/User`, and `Auditor` are recognized and tested. |
| Administrators assign, update, and remove role assignments; users can view roles and permissions | Complete for standalone Service 1 | Added POST/PUT/DELETE /users/{id}/role, GET /users/{id}/role, GET /roles, all prefixed. Removal restores the ordinary baseline role. Catalog is scoped to implemented Service 1 permissions; auditor read-only and employee own-role boundaries are enforced. Final active administrator is protected by conditional SQL. |
| User creation / last-login audit fields | Complete | User.created_at and last_login_at map the existing nullable columns. New creation/successful login record actual UTC times; unknown historical dates remain null. Client-supplied dates are rejected. |
| User-to-asset ownership relationship | Complete for existing User/Asset models | `Asset.owner_id` is restrictive and Asset create/update can assign it explicitly or from an unambiguous owner identifier. |
| Automated successful, invalid, unauthorized, status, and asset-regression tests | Complete for this batch | Full suite executed: 445 passed in 14.77s, including all 11 existing Asset cases. Tests cover all eleven Service 1 method/path combinations, four roles, nine protected-operation JWT/status matrices (including rejected refresh tokens), validation, database constraints, safe relationships, role lifecycle, concurrent final-administrator retention, ID reuse, and migration backup/rollback. Existing Asset tests remain unchanged. No measured coverage percentage claimed. |
| Postman Desktop collection and screenshot handoff | Prepared; manual evidence pending | Only postman/imports/User-Management.postman_collection.json is maintained for this Service 1 batch: 27 concise requests cover distinct explicit evidence requirements and necessary setup. Two disposable accounts and an Employee/Analyst/Auditor role cycle avoid repeated setups and authorization matrices. Blank paired environment and docs/user-management-postman-handoff.md describe exact order/evidence. Collection-only simplification: pytest not rerun; previous 445 passing result retained. No live collection run or screenshots claimed. |

### Service 1 completion batch and dependencies

The six original User APIs are retained. Five added role method/path
combinations use the same /Fatima-Bazzoun-Zeina prefix:

- GET /roles.
- GET /users/{id}/role.
- POST /users/{id}/role.
- PUT /users/{id}/role.
- DELETE /users/{id}/role.

The single-role design and removal-to-employee semantics are documented in
docs/user-management-api.md. No unfinished-service permission catalog or API
is presented as implemented.

Backup-first migration on 2026-10-20 added only ux_user_username_ci and
ux_user_email_ci. Existing timestamp columns already existed. Backup:
instance/backups/security-user-identity-20261020T163552193153Z.db.
Before/after row digests matched for every User, Asset, and AssetHistory row,
including stored password hashes. Counts remained 10 users, 4 assets, 0 history
records. SQLite integrity_check returned ok and foreign_key_check was empty.
No historical dates, credentials, user roles, or asset records were rewritten.

Subsequent approved local Postman setup created one additional disposable
administrator, without changing existing rows. Backup:
instance/backups/security-postman-admin-20261020T170845326374Z.db.
The private ready-to-import environment is
instance/postman/User-Management.ready.local.postman_environment.json.
Its credentials and the one-time local helper are ignored, not commit material.
The portable exported environment remains credential-free. Runtime IDs/JWTs are
captured from responses; no live collection execution or new pytest run is claimed.

**Pending dependency:** automatic successful/failed login, user creation/
deletion, role-change, unauthorized-access, and modification logging must be
integrated with the unfinished Service 5. This is not satisfied by asset
history. Future incident/log/notification/response-action foreign keys must
also be coordinated with their owning services. Standalone User APIs passing
tests does not make those cross-service requirements complete.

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

Latest actual local result (2026-10-20): `445 passed in 14.77s`.
