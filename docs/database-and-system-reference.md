# Database and system reference

Snapshot: 20 October 2026. This is an implementation reference for understanding the project and preparing diagrams, not a completed assignment report or execution evidence. It describes `app.py`, `security_reports.py`, the migration scripts, and the existing SQLite schema inspected read-only. No account values, credentials, database rows or screenshots are included.

Use [api.md](../api.md) for request/response contracts and [Postman index](../postman/README.md) for portable collections. The assignment remains the source of required behavior; a description here does not certify that every assignment requirement is satisfied.

## 1. Database foundations

- Engine: SQLite, accessed through Flask-SQLAlchemy/SQLAlchemy.
- Default URI: `sqlite:///security.db`, resolved by Flask under `instance/`, not necessarily the shell working directory. `SQLALCHEMY_DATABASE_URI` can override it.
- One shared database supports all nine functional services. There are 13 application tables, not nine separate databases.
- Integer primary keys identify entities. `sqlite_sequence` is an internal SQLite table, not a domain entity.
- The application enables `PRAGMA foreign_keys=ON` on its SQLite connections. Other tools must enable this on their own connections.
- Physical foreign keys use `ON DELETE RESTRICT`; there is no schema-level cascading deletion of business records.
- All current columns have no SQL `DEFAULT` clause. Defaults listed below are Python/ORM behavior; raw SQL inserts must supply required values.
- SQLite type affinity and `VARCHAR(n)` annotations do not themselves enforce every API length limit. Python validation and selected database `CHECK` constraints provide additional enforcement.
- Date/time columns are SQLAlchemy `DateTime`. APIs serialize UTC ISO-8601 timestamps with `Z`; SQLite may store naive textual representations. Legacy naive values are treated as UTC. Unknown historical user timestamps remain null rather than being invented.
- JSON history is stored in `TEXT`, decoded into JSON objects by serializers; there is no separate JSON document database.

## 2. Diagram-ready relationships

Read each row as parent 1 → child many. A nullable child FK permits zero or one parent per child; a required FK requires exactly one. A parent may have zero children. All physical FK targets are primary-key `id` columns.

| Parent | Child foreign-key column | Child may omit parent? | Deletion |
| --- | --- | --- | --- |
| department | asset.department_id | Yes | RESTRICT |
| user | asset.owner_id | Yes | RESTRICT |
| user | incident.assigned_analyst_id | Yes | RESTRICT |
| asset | incident.asset_id | No | RESTRICT |
| user | incident.reporter_id | No | RESTRICT |
| user | investigation_note.analyst_id | No | RESTRICT |
| incident | investigation_note.incident_id | No | RESTRICT |
| user | playbook.created_by | No | RESTRICT |
| user | response_action.assigned_user_id | Yes | RESTRICT |
| playbook | response_action.playbook_id | No | RESTRICT |
| user | action_execution_history.user_id | No | RESTRICT |
| user | notification.user_id | No | RESTRICT |
| asset | vulnerability.asset_id | No | RESTRICT |
| user | audit_log.user_id | Yes | RESTRICT |

There are **14 physical foreign keys**. Do not draw the following logical references as enforced foreign keys:

| Logical reference | Reason |
| --- | --- |
| asset_history.asset_id → asset.id | Asset deletion must retain its history. History lookup still works after deletion. |
| asset_history.user_id → user.id | Snapshot actor ID; user deletion has an application guard for these records. |
| action_execution_history.action_id → response_action.id | Retained after response action deletion. |
| action_execution_history.playbook_id → playbook.id | Retained after playbook deletion. |

`action_execution_history.user_id` **is** a physical FK. `user.department` is profile text, not a Department FK. `asset.department` and `asset.owner` are compatibility/display strings in addition to optional relational IDs. There is no direct Incident–Threat, Incident–Playbook, Incident–Vulnerability, Role–Permission or User–Role join table. Do not invent these relationships in an ER diagram.

## 3. Entity meanings and lifecycle

### Users and departments

`user` stores the identity, profile, hashed password, one primary role, account status and activity timestamps. `username` and `email` are independent, case-insensitively unique identifiers. Registration hashes a supplied password with Werkzeug; serialized user objects never include `password_hash`.

The four role strings are Security Administrator, Security Analyst, Regular Employee/User and Auditor. `USER_PERMISSIONS` is an in-code catalog of **User Management** capabilities, not a complete global permission table. No role creation/custom-role or multiple-role-assignment model exists.

New accounts default to Active and receive a real creation timestamp. Login rejects Inactive and Suspended accounts, verifies the hash and updates the real last-login timestamp. There is no public account-status mutation or password-reset endpoint.

`department` is populated/reused when assets are written, using a case-folded unique `name_key`. There is no Department CRUD service. Changing a user's department does not automatically change asset department records.

### Assets and asset history

Asset types: Server, Workstation, Database, Application, Network Device, Cloud Resource. Criticality: Low, Medium, High, Critical. Status: Active, Inactive, Under Maintenance (default Active). Operating system and location are optional, nullable strings.

Asset ownership accepts an existing explicit `owner_id`, with matching owner text, or resolves an unambiguous user full name/username/email. Canonical linked owner text is the user's full name. Unresolved or ambiguous legacy owner text remains valid without a fabricated user. An explicit null owner ID can unlink an asset. A referenced owner need not be Active. The department display text is linked to the normalized Department row.

Each asset creation, meaningful update and deletion writes history with action, real timestamp, authenticated actor and relevant changes. Updates store changed-field before/after values. Deletion stores a retained snapshot. History has no edit/delete API, but unlike action history it has **no database immutability trigger**. New asset IDs are allocated above both current asset IDs and retained history asset IDs to avoid reassociating deleted-asset evidence.

Asset deletion is blocked if an Incident or Vulnerability references it. The linked Department/User, unrelated assets, audit entries and asset history are not cascaded away.

### Incidents and investigation notes

Every incident has an existing asset and an Active reporter. The assignee is optional until assignment, and must be an Active Security Analyst. Admins and Employees can create incidents; an Employee can report only as themselves.

Lifecycle: Open → Under Investigation → Mitigated → Resolved → Closed. Only the next transition is accepted; resolved time is generated when resolving and retained when closing. Assignment, status and note permissions differ; see the API reference. Investigation notes retain their author and real timestamp and are nested in incident responses. Although the FK is named `analyst_id`, an authorized Administrator may author a note.

No incident deletion, generic incident editing, note editing or note deletion endpoint exists.

### Threat intelligence

Threats store a typed indicator, description, severity, source and creation date. Supported types: IP Address, Domain, File Hash, Malware Signature, Other Indicators. The type/value pair is unique after canonicalization; IP addresses are normalized, domains lowercased and validated as hostnames, and supported MD5/SHA-1/SHA-256 hexadecimal hashes lowercased.

Only description, severity and source are mutable. Threat data does not claim that a remote reputation/feed service verified an indicator. No direct incident FK exists.

### Audit logging

Audit logs contain nullable actor, action, description, timestamp, severity and related service. Severity choices differ from business severity: Information, Warning, Error, Critical.

`SecurityAuditService` persists security-sensitive changes in the same SQL transaction as local business writes. Required audit failure returns 503 and rolls back the operation. Denied access and failed login are sanitized; no request password, full body or JWT is stored. Anonymous/unverified events can have a null actor; the explicit administrator POST requires a real user ID. Successful read requests are not all individually logged.

Database UPDATE is prohibited by the `audit_log_immutable` trigger. Administrator DELETE is supported, creates a new deletion audit entry, and is therefore not equivalent to a fully undeletable log. No log PUT API exists.

### Vulnerabilities

A finding references one Asset, but not an assignee or Incident. CVE identifiers are format-checked/uppercased, not verified against a live CVE database. CVSS is a finite JSON number from 0 through 10; severity is a separate supplied enum, not automatically inferred from CVSS. A CVE is not unique because multiple findings/assets may share it.

Lifecycle: Open → Under Investigation → In Progress → Resolved → Closed. Resolution timestamps must be present exactly for Resolved/Closed states and cannot precede creation. The server generates a real resolution time when needed; supplied aware ISO timestamps are bounded by creation and current time. Concurrent transitions use conditional updates to reject stale changes.

### Notifications

Notifications are persisted in-app messages, not email/SMS sends. Each belongs to one User and has title, message, type, severity, status and timestamps. Types: Incident Assignment, Security Alert, System Notification, Threat Alert, Vulnerability Alert. Status: Unread → Read. Mark-read is idempotent: repeated success preserves the original read timestamp and does not create duplicate read audit events.

Manual administrator notifications can target an existing disabled account for retained records; automatic recipient selection uses Active eligible accounts. Employees and Analysts cannot read another recipient's messages; Auditors can read but cannot mark read.

### Playbooks, actions and retained execution history

A Playbook has an authenticated creator, descriptive category, severity and ordered ResponseActions. It does not have a direct incident FK. Within one playbook `step_number` is a unique positive integer; gaps are allowed.

Action lifecycle: Pending → In Progress → Completed. Pending can be unassigned; starting/completing requires an Active Administrator/Analyst assignee. All earlier steps must be Completed before a later step starts. Inserting a step behind the already-started frontier is rejected. Admins and Analysts may update actions; updates are not restricted to the assignee.

`ResponsePlaybookService` acquires a SQLite writer lock via a no-op parent update before inspecting ordering/state. This serializes API action addition, transition and playbook deletion. This is not a distributed lock.

Execution history stores CREATED/UPDATED/DELETED, actor, timestamp and JSON `{playbook, before, after}`. Snapshots include assignee username but not credentials. History's actor is FK-protected while deleted parent/action IDs are retained without FKs. Database triggers prohibit UPDATE and DELETE of history. Playbook/action/history IDs use AUTOINCREMENT where shown in the physical DDL.

Administrator playbook deletion explicitly records deletion snapshots and deletes its current actions and parent in one transaction, retaining history, users, notifications and logs. No after-deletion history API is provided; retained evidence remains in SQLite. “Response automation” here tracks assigned ordered actions; it does not run arbitrary commands, isolate machines, or call a remediation provider.

### Security reports

There is **no Report table**. Reports are generated on demand using HTTP GET requests to protected User, Asset, Incident, Threat, Vulnerability and Audit APIs, with the verified caller's Bearer token. Default source URLs point back to this Flask app. A report timestamp identifies generation, not a persisted report record. Source failure returns an explicit error rather than invented zero totals.

## 4. Physical schema dictionary

This section records the inspected database, including constraints/indexes/triggers. “Required” describes physical NOT NULL/PK rules, not the full API required-field rules. Some legacy-compatible nullable columns have stricter rules for newly created API records. ORM definitions are shown to distinguish Python defaults from SQL defaults.

### department (Department)

| Column | SQLite declared type | Required | Key/reference | Python/ORM default |
| --- | --- | --- | --- | --- |
| id | INTEGER | Yes | Primary key | None |
| name | VARCHAR(100) | Yes | — | None |
| name_key | VARCHAR(200) | Yes | — | None |

Physical DDL:

```sql
CREATE TABLE department (id INTEGER PRIMARY KEY, name VARCHAR(100) NOT NULL, name_key VARCHAR(200) NOT NULL UNIQUE);
```

Indexes: `sqlite_autoindex_department_1` (unique; name_key).

### asset (Asset)

| Column | SQLite declared type | Required | Key/reference | Python/ORM default |
| --- | --- | --- | --- | --- |
| id | INTEGER | Yes | Primary key | None |
| name | VARCHAR(100) | Yes | — | None |
| asset_type | VARCHAR(50) | Yes | — | None |
| ip_address | VARCHAR(45) | Yes | — | None |
| department | VARCHAR(100) | Yes | — | None |
| owner | VARCHAR(100) | Yes | — | None |
| criticality | VARCHAR(20) | Yes | — | None |
| status | VARCHAR(30) | No | — | `'Active'` |
| operating_system | VARCHAR(100) | No | — | None |
| location | VARCHAR(100) | No | — | None |
| owner_id | INTEGER | No | user.id (RESTRICT) | None |
| department_id | INTEGER | No | department.id (RESTRICT) | None |

Physical DDL:

```sql
CREATE TABLE asset (
	id INTEGER NOT NULL, 
	name VARCHAR(100) NOT NULL, 
	asset_type VARCHAR(50) NOT NULL, 
	ip_address VARCHAR(45) NOT NULL, 
	department VARCHAR(100) NOT NULL, 
	owner VARCHAR(100) NOT NULL, 
	criticality VARCHAR(20) NOT NULL, 
	status VARCHAR(30), operating_system VARCHAR(100), location VARCHAR(100), owner_id INTEGER REFERENCES "user"(id) ON DELETE RESTRICT, department_id INTEGER REFERENCES department(id) ON DELETE RESTRICT, 
	PRIMARY KEY (id)
);
```

Indexes: `ix_asset_department_id` (non-unique; department_id); `ix_asset_owner_id` (non-unique; owner_id).

```sql
CREATE INDEX ix_asset_department_id ON asset(department_id);
```

```sql
CREATE INDEX ix_asset_owner_id ON asset (owner_id);
```

### user (User)

| Column | SQLite declared type | Required | Key/reference | Python/ORM default |
| --- | --- | --- | --- | --- |
| id | INTEGER | Yes | Primary key | None |
| full_name | VARCHAR(100) | Yes | — | None |
| username | VARCHAR(80) | Yes | — | None |
| email | VARCHAR(120) | Yes | — | None |
| password_hash | VARCHAR(255) | Yes | — | None |
| department | VARCHAR(100) | Yes | — | None |
| role | VARCHAR(50) | Yes | — | None |
| account_status | VARCHAR(20) | No | — | `'Active'` |
| created_at | DATETIME | No | — | `lambda: datetime.now(timezone.utc)` |
| last_login_at | DATETIME | No | — | None |

Physical DDL:

```sql
CREATE TABLE user (
	id INTEGER NOT NULL, 
	full_name VARCHAR(100) NOT NULL, 
	username VARCHAR(80) NOT NULL, 
	email VARCHAR(120) NOT NULL, 
	password_hash VARCHAR(255) NOT NULL, 
	department VARCHAR(100) NOT NULL, 
	role VARCHAR(50) NOT NULL, 
	account_status VARCHAR(20), created_at DATETIME, last_login_at DATETIME, 
	PRIMARY KEY (id), 
	UNIQUE (username), 
	UNIQUE (email)
);
```

Indexes: `ux_user_email_ci` (unique; expression); `ux_user_username_ci` (unique; expression); `sqlite_autoindex_user_2` (unique; email); `sqlite_autoindex_user_1` (unique; username).

```sql
CREATE UNIQUE INDEX ux_user_email_ci ON user (lower(email));
```

```sql
CREATE UNIQUE INDEX ux_user_username_ci ON user (lower(username));
```

### asset_history (AssetHistory)

| Column | SQLite declared type | Required | Key/reference | Python/ORM default |
| --- | --- | --- | --- | --- |
| id | INTEGER | Yes | Primary key | None |
| asset_id | INTEGER | Yes | — | None |
| action | VARCHAR(20) | Yes | — | None |
| timestamp | DATETIME | Yes | — | `lambda: datetime.now(timezone.utc)` |
| user_id | INTEGER | Yes | — | None |
| changes | TEXT | Yes | — | None |

Physical DDL:

```sql
CREATE TABLE asset_history (
                    id INTEGER NOT NULL,
                    asset_id INTEGER NOT NULL,
                    action VARCHAR(20) NOT NULL,
                    timestamp DATETIME NOT NULL,
                    user_id INTEGER NOT NULL,
                    changes TEXT NOT NULL,
                    PRIMARY KEY (id)
                );
```

Indexes: `ix_asset_history_asset_id_timestamp` (non-unique; asset_id, timestamp).

```sql
CREATE INDEX ix_asset_history_asset_id_timestamp ON asset_history (asset_id, timestamp);
```

### incident (Incident)

| Column | SQLite declared type | Required | Key/reference | Python/ORM default |
| --- | --- | --- | --- | --- |
| id | INTEGER | Yes | Primary key | None |
| title | VARCHAR(200) | Yes | — | None |
| description | TEXT | Yes | — | None |
| category | VARCHAR(100) | Yes | — | None |
| severity | VARCHAR(20) | Yes | — | None |
| reporter_id | INTEGER | Yes | user.id (RESTRICT) | None |
| asset_id | INTEGER | Yes | asset.id (RESTRICT) | None |
| assigned_analyst_id | INTEGER | No | user.id (RESTRICT) | None |
| status | VARCHAR(30) | Yes | — | `'Open'` |
| created_at | DATETIME | Yes | — | `lambda: datetime.now(timezone.utc)` |
| resolved_at | DATETIME | No | — | None |

Physical DDL:

```sql
CREATE TABLE incident (
        id INTEGER PRIMARY KEY,
        title VARCHAR(200) NOT NULL,
        description TEXT NOT NULL,
        category VARCHAR(100) NOT NULL,
        severity VARCHAR(20) NOT NULL,
        reporter_id INTEGER NOT NULL REFERENCES user(id) ON DELETE RESTRICT,
        asset_id INTEGER NOT NULL REFERENCES asset(id) ON DELETE RESTRICT,
        assigned_analyst_id INTEGER REFERENCES user(id) ON DELETE RESTRICT,
        status VARCHAR(30) NOT NULL,
        created_at DATETIME NOT NULL,
        resolved_at DATETIME,
        CONSTRAINT ck_incident_severity CHECK(severity IN ('Low','Medium','High','Critical')),
        CONSTRAINT ck_incident_status CHECK(status IN ('Open','Under Investigation','Mitigated','Resolved','Closed'))
    );
```

Indexes: `ix_incident_assigned_analyst_id` (non-unique; assigned_analyst_id); `ix_incident_asset_id` (non-unique; asset_id); `ix_incident_reporter_id` (non-unique; reporter_id).

```sql
CREATE INDEX ix_incident_assigned_analyst_id ON incident(assigned_analyst_id);
```

```sql
CREATE INDEX ix_incident_asset_id ON incident(asset_id);
```

```sql
CREATE INDEX ix_incident_reporter_id ON incident(reporter_id);
```

### investigation_note (InvestigationNote)

| Column | SQLite declared type | Required | Key/reference | Python/ORM default |
| --- | --- | --- | --- | --- |
| id | INTEGER | Yes | Primary key | None |
| incident_id | INTEGER | Yes | incident.id (RESTRICT) | None |
| analyst_id | INTEGER | Yes | user.id (RESTRICT) | None |
| content | TEXT | Yes | — | None |
| created_at | DATETIME | Yes | — | `lambda: datetime.now(timezone.utc)` |

Physical DDL:

```sql
CREATE TABLE investigation_note (
        id INTEGER PRIMARY KEY,
        incident_id INTEGER NOT NULL REFERENCES incident(id) ON DELETE RESTRICT,
        analyst_id INTEGER NOT NULL REFERENCES user(id) ON DELETE RESTRICT,
        content TEXT NOT NULL,
        created_at DATETIME NOT NULL
    );
```

Indexes: `ix_investigation_note_analyst_id` (non-unique; analyst_id); `ix_investigation_note_incident_id` (non-unique; incident_id).

```sql
CREATE INDEX ix_investigation_note_analyst_id ON investigation_note(analyst_id);
```

```sql
CREATE INDEX ix_investigation_note_incident_id ON investigation_note(incident_id);
```

### playbook (Playbook)

| Column | SQLite declared type | Required | Key/reference | Python/ORM default |
| --- | --- | --- | --- | --- |
| id | INTEGER | Yes | Primary key | None |
| name | VARCHAR(200) | Yes | — | None |
| description | TEXT | Yes | — | None |
| incident_category | VARCHAR(100) | Yes | — | None |
| severity | VARCHAR(20) | Yes | — | None |
| created_by | INTEGER | Yes | user.id (RESTRICT) | None |
| created_at | DATETIME | Yes | — | `lambda: datetime.now(timezone.utc)` |

Physical DDL:

```sql
CREATE TABLE playbook (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name VARCHAR(200) NOT NULL,
        description TEXT NOT NULL,
        incident_category VARCHAR(100) NOT NULL,
        severity VARCHAR(20) NOT NULL,
        created_by INTEGER NOT NULL REFERENCES user(id) ON DELETE RESTRICT,
        created_at DATETIME NOT NULL,
        CONSTRAINT ck_playbook_severity CHECK(severity IN ('Low','Medium','High','Critical'))
    );
```

Indexes: `ix_playbook_created_by` (non-unique; created_by).

```sql
CREATE INDEX ix_playbook_created_by ON playbook(created_by);
```

### response_action (ResponseAction)

| Column | SQLite declared type | Required | Key/reference | Python/ORM default |
| --- | --- | --- | --- | --- |
| id | INTEGER | Yes | Primary key | None |
| playbook_id | INTEGER | Yes | playbook.id (RESTRICT) | None |
| action_description | TEXT | Yes | — | None |
| step_number | INTEGER | Yes | — | None |
| status | VARCHAR(20) | Yes | — | `'Pending'` |
| assigned_user_id | INTEGER | No | user.id (RESTRICT) | None |
| created_at | DATETIME | Yes | — | `lambda: datetime.now(timezone.utc)` |
| completed_at | DATETIME | No | — | None |

Physical DDL:

```sql
CREATE TABLE response_action (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        playbook_id INTEGER NOT NULL REFERENCES playbook(id) ON DELETE RESTRICT,
        action_description TEXT NOT NULL,
        step_number INTEGER NOT NULL,
        status VARCHAR(20) NOT NULL,
        assigned_user_id INTEGER REFERENCES user(id) ON DELETE RESTRICT,
        created_at DATETIME NOT NULL,
        completed_at DATETIME,
        CONSTRAINT uq_response_action_step UNIQUE(playbook_id,step_number),
        CONSTRAINT ck_response_action_step CHECK(step_number > 0),
        CONSTRAINT ck_response_action_status CHECK(status IN ('Pending','In Progress','Completed')),
        CONSTRAINT ck_response_action_assignee CHECK(status = 'Pending' OR assigned_user_id IS NOT NULL),
        CONSTRAINT ck_response_action_completion CHECK((status = 'Completed') = (completed_at IS NOT NULL)),
        CONSTRAINT ck_response_action_dates CHECK(completed_at IS NULL OR completed_at >= created_at)
    );
```

Indexes: `ix_response_action_assigned_user_id` (non-unique; assigned_user_id); `ix_response_action_playbook_id` (non-unique; playbook_id); `sqlite_autoindex_response_action_1` (unique; playbook_id, step_number).

```sql
CREATE INDEX ix_response_action_assigned_user_id ON response_action(assigned_user_id);
```

```sql
CREATE INDEX ix_response_action_playbook_id ON response_action(playbook_id);
```

### action_execution_history (ActionExecutionHistory)

| Column | SQLite declared type | Required | Key/reference | Python/ORM default |
| --- | --- | --- | --- | --- |
| id | INTEGER | Yes | Primary key | None |
| action_id | INTEGER | Yes | — | None |
| playbook_id | INTEGER | Yes | — | None |
| event | VARCHAR(20) | Yes | — | None |
| user_id | INTEGER | Yes | user.id (RESTRICT) | None |
| timestamp | DATETIME | Yes | — | `lambda: datetime.now(timezone.utc)` |
| changes | TEXT | Yes | — | None |

Physical DDL:

```sql
CREATE TABLE action_execution_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        action_id INTEGER NOT NULL,
        playbook_id INTEGER NOT NULL,
        event VARCHAR(20) NOT NULL,
        user_id INTEGER NOT NULL REFERENCES user(id) ON DELETE RESTRICT,
        timestamp DATETIME NOT NULL,
        changes TEXT NOT NULL,
        CONSTRAINT ck_action_history_event CHECK(event IN ('CREATED','UPDATED','DELETED'))
    );
```

Indexes: `ix_action_execution_history_user_id` (non-unique; user_id); `ix_action_execution_history_playbook_id` (non-unique; playbook_id); `ix_action_execution_history_action_id` (non-unique; action_id).

```sql
CREATE INDEX ix_action_execution_history_user_id ON action_execution_history(user_id);
```

```sql
CREATE INDEX ix_action_execution_history_playbook_id ON action_execution_history(playbook_id);
```

```sql
CREATE INDEX ix_action_execution_history_action_id ON action_execution_history(action_id);
```

Trigger `action_history_no_update`:

```sql
CREATE TRIGGER action_history_no_update BEFORE UPDATE ON action_execution_history BEGIN SELECT RAISE(ABORT, 'Action execution history is immutable'); END;
```

Trigger `action_history_no_delete`:

```sql
CREATE TRIGGER action_history_no_delete BEFORE DELETE ON action_execution_history BEGIN SELECT RAISE(ABORT, 'Action execution history is immutable'); END;
```

### notification (Notification)

| Column | SQLite declared type | Required | Key/reference | Python/ORM default |
| --- | --- | --- | --- | --- |
| id | INTEGER | Yes | Primary key | None |
| user_id | INTEGER | Yes | user.id (RESTRICT) | None |
| title | VARCHAR(200) | Yes | — | None |
| message | TEXT | Yes | — | None |
| notification_type | VARCHAR(30) | Yes | — | None |
| severity | VARCHAR(20) | Yes | — | None |
| status | VARCHAR(10) | Yes | — | `'Unread'` |
| created_at | DATETIME | Yes | — | `lambda: datetime.now(timezone.utc)` |
| read_at | DATETIME | No | — | None |

Physical DDL:

```sql
CREATE TABLE notification (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES user(id) ON DELETE RESTRICT,
    title VARCHAR(200) NOT NULL,
    message TEXT NOT NULL,
    notification_type VARCHAR(30) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    status VARCHAR(10) NOT NULL,
    created_at DATETIME NOT NULL,
    read_at DATETIME,
    CONSTRAINT ck_notification_type CHECK(notification_type IN ('Incident Assignment','Security Alert','System Notification','Threat Alert','Vulnerability Alert')),
    CONSTRAINT ck_notification_severity CHECK(severity IN ('Low','Medium','High','Critical')),
    CONSTRAINT ck_notification_status CHECK(status IN ('Unread','Read')),
    CONSTRAINT ck_notification_read CHECK((status = 'Read') = (read_at IS NOT NULL)),
    CONSTRAINT ck_notification_dates CHECK(read_at IS NULL OR read_at >= created_at)
);
```

Indexes: `ix_notification_user_id` (non-unique; user_id).

```sql
CREATE INDEX ix_notification_user_id ON notification(user_id);
```

### vulnerability (Vulnerability)

| Column | SQLite declared type | Required | Key/reference | Python/ORM default |
| --- | --- | --- | --- | --- |
| id | INTEGER | Yes | Primary key | None |
| title | VARCHAR(200) | Yes | — | None |
| description | TEXT | Yes | — | None |
| cve_identifier | VARCHAR(28) | Yes | — | None |
| cvss_score | FLOAT | Yes | — | None |
| severity | VARCHAR(20) | Yes | — | None |
| asset_id | INTEGER | Yes | asset.id (RESTRICT) | None |
| discovery_source | VARCHAR(200) | Yes | — | None |
| status | VARCHAR(30) | Yes | — | `'Open'` |
| created_at | DATETIME | Yes | — | `lambda: datetime.now(timezone.utc)` |
| resolved_at | DATETIME | No | — | None |

Physical DDL:

```sql
CREATE TABLE vulnerability (
    id INTEGER PRIMARY KEY,
    title VARCHAR(200) NOT NULL,
    description TEXT NOT NULL,
    cve_identifier VARCHAR(28) NOT NULL,
    cvss_score FLOAT NOT NULL,
    severity VARCHAR(20) NOT NULL,
    asset_id INTEGER NOT NULL REFERENCES asset(id) ON DELETE RESTRICT,
    discovery_source VARCHAR(200) NOT NULL,
    status VARCHAR(30) NOT NULL,
    created_at DATETIME NOT NULL,
    resolved_at DATETIME,
    CONSTRAINT ck_vulnerability_cvss CHECK(cvss_score >= 0 AND cvss_score <= 10),
    CONSTRAINT ck_vulnerability_severity CHECK(severity IN ('Low','Medium','High','Critical')),
    CONSTRAINT ck_vulnerability_status CHECK(status IN ('Open','Under Investigation','In Progress','Resolved','Closed')),
    CONSTRAINT ck_vulnerability_resolution CHECK((status IN ('Resolved','Closed')) = (resolved_at IS NOT NULL)),
    CONSTRAINT ck_vulnerability_dates CHECK(resolved_at IS NULL OR resolved_at >= created_at)
);
```

Indexes: `ix_vulnerability_asset_id` (non-unique; asset_id); `ix_vulnerability_cve_identifier` (non-unique; cve_identifier).

```sql
CREATE INDEX ix_vulnerability_asset_id ON vulnerability(asset_id);
```

```sql
CREATE INDEX ix_vulnerability_cve_identifier ON vulnerability(cve_identifier);
```

### threat (Threat)

| Column | SQLite declared type | Required | Key/reference | Python/ORM default |
| --- | --- | --- | --- | --- |
| id | INTEGER | Yes | Primary key | None |
| threat_type | VARCHAR(30) | Yes | — | None |
| threat_value | VARCHAR(2048) | Yes | — | None |
| description | TEXT | Yes | — | None |
| severity | VARCHAR(20) | Yes | — | None |
| source | VARCHAR(200) | Yes | — | None |
| date_added | DATETIME | Yes | — | `lambda: datetime.now(timezone.utc)` |

Physical DDL:

```sql
CREATE TABLE threat (
    id INTEGER PRIMARY KEY,
    threat_type VARCHAR(30) NOT NULL,
    threat_value VARCHAR(2048) NOT NULL,
    description TEXT NOT NULL,
    severity VARCHAR(20) NOT NULL,
    source VARCHAR(200) NOT NULL,
    date_added DATETIME NOT NULL,
    CONSTRAINT uq_threat_indicator UNIQUE(threat_type, threat_value),
    CONSTRAINT ck_threat_type CHECK(threat_type IN ('IP Address','Domain','File Hash','Malware Signature','Other Indicators')),
    CONSTRAINT ck_threat_severity CHECK(severity IN ('Low','Medium','High','Critical'))
);
```

Indexes: `sqlite_autoindex_threat_1` (unique; threat_type, threat_value).

### audit_log (AuditLog)

| Column | SQLite declared type | Required | Key/reference | Python/ORM default |
| --- | --- | --- | --- | --- |
| id | INTEGER | Yes | Primary key | None |
| user_id | INTEGER | No | user.id (RESTRICT) | None |
| action | VARCHAR(100) | Yes | — | None |
| description | TEXT | Yes | — | None |
| timestamp | DATETIME | Yes | — | `lambda: datetime.now(timezone.utc)` |
| severity | VARCHAR(20) | Yes | — | None |
| related_service | VARCHAR(100) | Yes | — | None |

Physical DDL:

```sql
CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES user(id) ON DELETE RESTRICT,
    action VARCHAR(100) NOT NULL,
    description TEXT NOT NULL,
    timestamp DATETIME NOT NULL,
    severity VARCHAR(20) NOT NULL,
    related_service VARCHAR(100) NOT NULL,
    CONSTRAINT ck_audit_severity CHECK(severity IN ('Information','Warning','Error','Critical'))
);
```

Indexes: `ix_audit_log_timestamp` (non-unique; timestamp); `ix_audit_log_user_id` (non-unique; user_id).

```sql
CREATE INDEX ix_audit_log_timestamp ON audit_log(timestamp);
```

```sql
CREATE INDEX ix_audit_log_user_id ON audit_log(user_id);
```

Trigger `audit_log_immutable`:

```sql
CREATE TRIGGER audit_log_immutable BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'Audit logs are immutable'); END;
```

## 5. Current system architecture

### Components and responsibilities

| Component | Current responsibility |
| --- | --- |
| Postman desktop | Student executes genuine HTTP requests and captures evidence; it is not the backend. |
| app.py / Flask | All nine service route groups, JWT callbacks, validation, role/ownership checks, serializers and transaction coordination. |
| SQLAlchemy model objects | The 13 domain tables and relationships above. |
| SecurityAuditService | Shared local transactional audit insertion. |
| NotificationService | Shared local notification creation and eligible-recipient selection. |
| ResponsePlaybookService | Local action ordering/locking and retained history. |
| security_reports.py / ReportAPIClient | Bounded, authenticated HTTP reads from trusted configured API sources. |
| SecurityReportsService | Validates source records and calculates current report aggregates. |
| SQLite | Shared persistent storage; FK, selected CHECK/UNIQUE rules and history/log triggers. |
| migrations/*.py | Explicit compatibility checks, backup-first additive migration operations. |
| Local pytest files | Isolated automated verification, not professor evidence and not committed under the agreed policy. |

The “services” are currently logical API domains within a modular monolithic Flask backend. If the assignment requires independently deployed services and cross-service HTTP calls everywhere, that remains an architecture/integration gap. A diagram of nine independent containers/databases would misrepresent the implementation. There is no message broker, background job scheduler, external identity provider, frontend application or notification delivery provider in this checkout.

### Request processing and security boundary

1. Postman sends the correct HTTP method to the full student-prefixed route.
2. JWT validation checks signature, expiry and subject/account binding when present.
3. Protected-operation decorators reload the User, reject missing/disabled accounts and evaluate the current role from the database, not a client-selected role.
4. Resource-specific checks enforce Employee self-access, assigned-Analyst incident access, and notification ownership.
5. Input validation checks exact allowed fields, required fields, formats, enums, foreign references and lifecycle rules.
6. Reads return explicitly serialized safe JSON. Mutations coordinate business writes, required history, notifications and audit before commit.
7. A required supporting persistence failure rolls back instead of silently reporting success.

JWT access tokens expire after eight hours. Password hashing uses Werkzeug generation/check functions; plaintext is transient input only. New tokens include an HMAC account binding derived from user ID/password hash and the configured JWT secret. Older tokens without the binding remain accepted until expiry for compatibility; no refresh, logout/revocation, password reset or account-status-management API exists.

### Cross-domain flows for sequence diagrams

| Trigger | Business operation | Additional effects in the same local transaction |
| --- | --- | --- |
| Registration / profile / role / deletion | User change | Audit; role changes also notify active Administrators. |
| Asset create/update/delete | Asset and department/owner linkage | AssetHistory snapshot/diff plus audit. |
| Incident assignment | Set Active Analyst assignee | Incident Assignment notification plus audit. |
| Incident status/note | Enforce next status / append note | Audit. |
| High/Critical threat create/update | Threat change | Threat Alert to active Admins/Analysts plus audit. |
| High/Critical vulnerability create/update | Vulnerability change | Vulnerability Alert to active Admins/Analysts plus audit. |
| Explicit Warning/Error/Critical audit POST | Audit row | Security Alert to active Administrators (mapped Medium/High/Critical). |
| Notification read/delete/manual create | Notification change | Audit; idempotent repeated read does not duplicate it. |
| Playbook action add/update/delete | Ordered action change | Retained action history plus audit; reassignment notifies new assignee. |
| Report GET | Verified HTTP reads of required source APIs | In-memory aggregation only; no report-table insert. |

Unauthorized-request logging does not recursively create security-alert notifications. These shared local service calls are **not HTTP integration**. Remote audit/notification extraction requires a service-authentication and transaction/outbox design: public log/notification creation endpoints are Administrator-only, so blindly forwarding an Employee/Analyst JWT will fail. Making remote calls while holding a SQLite write lock is not an implemented safe distributed transaction.

### Configuration and startup

From the project root in PowerShell, use the existing virtual environment and locally supplied strong secret:

```powershell
# JWT_SECRET_KEY must already be defined locally or in the ignored .env file.
.\.venv\Scripts\python.exe -m flask --app app run --host 127.0.0.1 --port 5000 --no-reload
```

Do not restart a server while the student is capturing evidence. An unset `JWT_SECRET_KEY` causes startup failure deliberately; no fallback secret is committed. Never paste it into the report or Postman exports.

| Configuration | Purpose/default |
| --- | --- |
| JWT_SECRET_KEY | Required strong local secret, no default. |
| SQLALCHEMY_DATABASE_URI | Defaults to sqlite:///security.db under Flask instance directory; use an absolute URI to remove ambiguity. |
| REPORT_SOURCE_BASE_URL | Defaults to http://127.0.0.1:5000/Fatima-Bazzoun-Zeina. |
| REPORT_USERS_URL, REPORT_ASSETS_URL, REPORT_INCIDENTS_URL, REPORT_THREATS_URL, REPORT_ACTIVITY_URL, REPORT_VULNERABILITIES_URL | Optional trusted complete source URLs; override individual defaults. |

Report source requests have a four-second timeout, eight-MiB response cap, JSON/content validation and redirects disabled. Only operator-configured destinations receive the verified token. Keep HTTPS certificate verification enabled for remote use. Wrong-host/port configuration can make report generation fail even if local database rows exist.

### Safe migration and deletion policy

Migration scripts: user_identity_migration.py, asset_management_migration.py, incident_management_migration.py, threat_intelligence_migration.py, security_audit_migration.py, vulnerability_management_migration.py, notification_management_migration.py, security_playbooks_migration.py. Review each script's CLI/options before using it. No migration is executed by this documentation task.

For an existing installation: stop competing writes only with the student's approval; resolve the exact database path; perform a read-only dry run where supported; review compatibility warnings; use the backup-first script; retain the backup outside Git; verify integrity/FK checks and prior-row preservation; then run isolated regression tests and resume the server. Do not use drop_all, delete/reset the file, or db.create_all as a substitute for a compatibility migration. Some additive scripts create new tables while preserving old ones; earlier scripts may rebuild a table transactionally to add constraints, so review the exact plan rather than calling every script pure ALTER TABLE.

User deletion is guarded **hard deletion**, not soft deletion. It rejects self-deletion, deletion of the final Active Administrator, asset ownership/history actors and any physical FK reference. Logged-in/test users commonly have retained audit references and therefore cannot be deleted (409). This preserves accountable records rather than cascading them away. Soft deletion would need an explicitly reviewed model/auth/uniqueness policy; it is not silently implemented here.

### Diagram/report handoff instructions

Ask a diagram generator to use this document as facts, with:
- ERD: 13 entities, the 14 solid physical-FK edges, and separately styled logical retained-history references.
- Component/deployment diagram: one Flask process, one shared SQLite database, Postman client, internal domain classes, plus loopback/configured HTTP report reads.
- User sequence: login → JWT → role/self check → validation → transaction → safe JSON.
- Asset sequence: authenticated Administrator → asset/dept/owner validation → Asset + AssetHistory + Audit → commit; delete conflicts leave all unchanged.
- Incident sequence: report → assignment + notification → ordered lifecycle + notes.
- Playbook sequence: writer lock → previous-step validation → action + retained history + optional notification + audit → commit/rollback.
- Report sequence: Admin/Auditor → protected report endpoint → protected source APIs → payload validation → aggregate JSON or explicit dependency error.

Use the full student name and genuine teammate attribution supplied by the student, not guessed authorship. Do not infer evidence from these diagrams. Reconcile final report claims with the assignment, current manual Postman screenshots and actual test output.

## 6. Verification scope and known limits

This documentation/export batch does not alter code, migrate data, reset credentials, rerun pytest or execute collections against the live server. It uses source inspection and read-only schema metadata. Prior recorded full-suite result: **3,049 passed**; that result belongs to the preceding implementation verification, not a new run or a coverage percentage.

The user reports completing the Service 9 Postman session; this document does not independently verify screenshot contents. JSON/schema/script checks establish artifact structure only, not backend execution success.

Known items to describe honestly: shared-service architecture rather than independent deployment; local rather than remote audit/notification integration; Auditor threat-search permission differs between general assignment wording and the narrower current Service 4 route (current route denies Auditor); no external feed/CVE verification, email/SMS delivery or real command-execution engine; retained deleted-playbook history has no HTTP retrieval endpoint; legacy JWT compatibility; no pagination, refresh/revocation, rate limiting or universal JSON 404/405 handler. Do not introduce these features without agreed ownership/scope.

