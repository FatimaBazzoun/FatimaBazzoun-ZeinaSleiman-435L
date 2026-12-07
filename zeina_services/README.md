# Sprint II - Services 1, 2, 3 (Zeina Sleiman)

The Sprint I code below was imported without changes in one commit. Sprint II work was added after it.

| Requirement | Where | How to run (from `zeina_services/`) |
|---|---|---|
| 1. PyBuilder + Makefile | `sprint2/<service>/build.py`, `Makefile` | `cd sprint2/users && make install build test coverage package clean` |
| 2. Pytest | `tests/test_users.py`, `test_assets.py`, `test_incidents.py`, `conftest.py` | `python -m pytest -v` (121 tests, temporary databases only) |
| 3. Docker | `sprint2/<service>/Dockerfile`, `docker-compose.yml` | `cp .env.example .env`, set the key, `docker compose up -d --build`, `docker compose exec users python database/seed.py` |
| 4. Profiling | `profiling/` | `python -m profiling.run_profile users after` then `python -m profiling.compare users` |
| 5. HTTP status codes | `app/errors.py` | `postman/sprint2_collection.json`, or `bash sprint2/http_evidence.sh` |
| 6a. Health and readiness checks | `app/health.py` | `GET /health`, `GET /ready` on each service |
| 6b. Secure configuration management | `config.py`, `.env.example`, `sprint2/rotate_key.sh` | `bash sprint2/rotate_key.sh start`, then `finish` |
| 6c. Security data analytics | `app/services/incidents.py` | `GET /incidents/analytics?days=30&top=5` |

Ports: users 5201 -> 5001, assets 5202 -> 5002, incidents 5203 -> 5003. Real command output is in `evidence/`.

Optimizations measured before and after (see `evidence/profiling/<service>/comparison.txt`):
1. Users: expression indexes on `lower(username)` and `lower(email)`.
2. Assets: owners loaded with a JOIN in `GET /assets` and `GET /assets/search`.
3. Incidents: reporter, analyst and asset loaded with JOINs in `GET /incidents`.

---

# SIRMS Backend - Services 1, 2, 3

Security Incident Detection and Response Management System (EECE 435L Final Project, Sprint I).

| Service | Prefix | Student |
|---|---|---|
| 1. Users and Identity Management | `/users` | Zeina Sleiman |
| 2. Asset Management | `/assets` | Zeina Sleiman |
| 3. Incident Management | `/incidents` | Zeina Sleiman |

Stack: Python 3 / Flask / Flask-SQLAlchemy / SQLite / PyJWT / bcrypt.

## Run it

```bash
python -m venv .venv
.venv\Scripts\activate            # Windows   (source .venv/bin/activate on macOS/Linux)
pip install -r requirements.txt
python database/seed.py           # creates database/sirms.db + sample data
python run.py                     # http://127.0.0.1:5000
```

Run the automated end-to-end test (81 checks across all routes):

```bash
python database/seed.py && python tests/smoke_test.py
```

Seeded accounts (password for all: `Passw0rd!`):

| username | role | user_id |
|---|---|---|
| admin | Security Administrator | 1 |
| analyst1 | Security Analyst | 2 |
| auditor1 | Auditor | 3 |
| user1 | Regular User | 4 |
| suspended1 | Regular User (Suspended, cannot log in) | 5 |

## Project layout

```
run.py                     entry point
config.py                  DB path, JWT secret
app/__init__.py            app factory, registers the three blueprints
app/auth.py                JWT generation, @require_roles RBAC decorator, audit() helper
app/validators.py          input validation (email, IP, password, enums, required fields)
app/errors.py              uniform {"status":"error","message":...} responses
app/models/                users, assets, incidents + investigation_notes, logs, notifications
app/services/users.py      Service 1 routes
app/services/assets.py     Service 2 routes
app/services/incidents.py  Service 3 routes
database/schema.sql        DDL for all tables
database/seed.py           creates + seeds the DB
postman/collection.json    Postman collection (import with environment.json, run a login first)
postman/environment.json   Postman environment: base_url + token
tests/smoke_test.py        end-to-end checks
```

## Authentication and authorization

1. `POST /users/login` checks the bcrypt hash and returns a JWT (HS256, 8 h expiry) containing `user_id`, `username`, `role`.
2. Protected routes require `Authorization: Bearer <token>`.
3. `@require_roles(...)` in [app/auth.py](app/auth.py) decodes the token, reloads the user from the DB (so deleted or suspended accounts are rejected even with a valid token), checks the role, and on failure writes an `UNAUTHORIZED_ACCESS` row to the `logs` table before returning 403.
4. Ownership rules inside views: a Regular User may only read/update their own account and only read incidents they reported; an Analyst may only read/update/add notes to incidents assigned to them.

Audit events written automatically: `LOGIN_SUCCESS`, `LOGIN_FAILED`, `LOGIN_BLOCKED`, `USER_CREATED`, `USER_UPDATED`, `USER_DELETED`, `ROLE_CHANGED`, `UNAUTHORIZED_ACCESS`, `ASSET_CREATED/UPDATED/DELETED`, `INCIDENT_CREATED`, `INCIDENT_ASSIGNED`, `INCIDENT_STATUS_UPDATED`, `INVESTIGATION_NOTE_ADDED`.

## API reference

All error responses have the shape `{"status": "error", "message": "...", "details": {...}}`.
Common errors: `400` validation, `401` missing/invalid token or bad credentials, `403` insufficient permission, `404` resource not found, `409` conflict (duplicate / referenced record).

### Service 1 - Users (`/users`) - Zeina Sleiman

| # | Method | Endpoint | Roles | Purpose |
|---|---|---|---|---|
| 1 | POST | `/users/register` | public (Regular User); Admin for other roles | Create account |
| 2 | POST | `/users/login` | public | Authenticate, get JWT |
| 3 | PUT | `/users/{id}` | Admin, own account | Update full_name / email / department (Admin: also role, account_status) |
| 4 | DELETE | `/users/{id}` | Admin | Delete account |
| 5 | GET | `/users` | Admin, Auditor | List all users |
| 6 | GET | `/users/{username}` | Admin, Auditor, own account | Get one user |

**Register** request:
```json
{"full_name":"Nour Khalil","username":"nour.k","email":"nour.k@sirms.local",
 "password":"Passw0rd!","department":"Marketing","role":"Regular User"}
```
Response `201`:
```json
{"status":"success","message":"User registered successfully","user":{"user_id":6,"username":"nour.k","role":"Regular User","account_status":"Active", "...":"..."}}
```
Validation: all six fields required; email regex; username 3-30 chars `[A-Za-z0-9_.-]`; password 8+ chars with upper, lower and digit; username/email unique (409).

**Login** request `{"username":"admin","password":"Passw0rd!"}` (email accepted instead of username).
Response `200`: `{"status":"success","token":"<jwt>","token_type":"Bearer","user":{...}}`.
Errors: `401` invalid credentials (same message for unknown user and wrong password), `403` account Inactive/Suspended.

### Service 2 - Assets (`/assets`) - Zeina Sleiman

| # | Method | Endpoint | Roles | Purpose |
|---|---|---|---|---|
| 1 | POST | `/assets` | Admin | Add asset |
| 2 | PUT | `/assets/{id}` | Admin | Update asset |
| 3 | DELETE | `/assets/{id}` | Admin | Delete asset (409 if linked to incidents) |
| 4 | GET | `/assets` | Admin, Auditor | List all |
| 5 | GET | `/assets/{id}` | Admin, Analyst, Auditor | One asset + related incidents |
| 6 | GET | `/assets/search?...` | Admin, Analyst, Auditor | Filter by `asset_name`, `asset_type`, `ip_address`, `department`, `criticality_level`, `status` |

**Create** request:
```json
{"asset_name":"Backup Server 02","asset_type":"Server","ip_address":"10.0.1.99",
 "department":"IT","owner":"admin","criticality_level":"High",
 "operating_system":"Debian 12","location":"Beirut DC","status":"Active"}
```
Enums: `asset_type` Server | Workstation | Database | Application | Network Device | Cloud Resource; `criticality_level` Low | Medium | High | Critical; `status` Active | Inactive | Under Maintenance. `ip_address` is validated with Python's `ipaddress` module (IPv4 or IPv6). `owner` is a username or user_id and must exist.

### Service 3 - Incidents (`/incidents`) - Zeina Sleiman

| # | Method | Endpoint | Roles | Purpose |
|---|---|---|---|---|
| 1 | POST | `/incidents` | Admin, Regular User | Report incident |
| 2 | GET | `/incidents` | Admin, Auditor | List all |
| 3 | GET | `/incidents/{id}` | Admin, Auditor, Analyst (assigned), User (own) | One incident with notes |
| 4 | PUT | `/incidents/{id}/assign` | Admin | Assign to a Security Analyst |
| 5 | PUT | `/incidents/{id}/status` | Admin, Analyst (assigned) | Advance lifecycle |
| 6 | POST | `/incidents/{id}/notes` | Admin, Analyst (assigned) | Add investigation note |

**Create** request:
```json
{"title":"Ransomware note on HR workstation","description":"...",
 "category":"Malware Infection","severity":"Critical","affected_asset":2}
```
`reporter` is taken from the JWT (Admin may override with a username/user_id). `category`: Malware Infection | Unauthorized Access | Phishing Attack | Data Leakage | Account Compromise | Denial of Service | Other.

**Assign** request `{"analyst_id": 2}`. Checks: incident exists, target has role Security Analyst and is Active, incident not Closed. Writes an audit log and an `Incident Assignment` notification row.

**Status** request `{"status":"Under Investigation"}`. Only the next step in
`Open -> Under Investigation -> Mitigated -> Resolved -> Closed` is accepted; anything else returns `400` with `allowed_next_status`. `resolution_date` is set when reaching Resolved.

**Note** request `{"note_content":"..."}`. Stored in `investigation_notes` with FK to the incident and to the analyst from the JWT.

## Database

See [database/schema.sql](database/schema.sql). Relationships:

- users 1 - N assets (owner_id)
- users 1 - N incidents (reporter_id), users 1 - N incidents (assigned_analyst_id)
- assets 1 - N incidents (asset_id)
- incidents 1 - N investigation_notes; users 1 - N investigation_notes
- users 1 - N logs; users 1 - N notifications

Passwords are stored only as bcrypt hashes. Logs are append-only from the application side.
