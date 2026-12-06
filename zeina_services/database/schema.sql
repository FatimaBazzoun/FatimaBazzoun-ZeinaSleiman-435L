-- ============================================================================
-- Security Incident Detection and Response Management System (SIRMS)
-- Database schema - SQLite
-- Author: Zeina Sleiman (Services 1, 2, 3 + shared logs / notifications tables)
--
-- The application creates these tables automatically through SQLAlchemy
-- (db.create_all()). This file is the equivalent hand-written DDL for
-- documentation and for recreating the database manually:
--     sqlite3 database/sirms.db < database/schema.sql
-- ============================================================================

PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------------------
-- Users (Service 1)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    user_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name        VARCHAR(120) NOT NULL,
    username         VARCHAR(60)  NOT NULL UNIQUE,
    email            VARCHAR(120) NOT NULL UNIQUE,
    password_hash    VARCHAR(128) NOT NULL,                       -- bcrypt hash, never plain text
    department       VARCHAR(80)  NOT NULL,
    role             VARCHAR(40)  NOT NULL DEFAULT 'Regular User'
                     CHECK (role IN ('Security Administrator','Security Analyst','Regular User','Auditor')),
    account_status   VARCHAR(20)  NOT NULL DEFAULT 'Active'
                     CHECK (account_status IN ('Active','Inactive','Suspended')),
    created_date     DATETIME     NOT NULL,
    last_login_date  DATETIME
);

-- ---------------------------------------------------------------------------
-- Assets (Service 2)   one user owns many assets
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS assets (
    asset_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_name        VARCHAR(120) NOT NULL,
    asset_type        VARCHAR(40)  NOT NULL
                      CHECK (asset_type IN ('Server','Workstation','Database','Application','Network Device','Cloud Resource')),
    ip_address        VARCHAR(45)  NOT NULL,
    operating_system  VARCHAR(80),
    owner_id          INTEGER      NOT NULL REFERENCES users(user_id),
    department        VARCHAR(80)  NOT NULL,
    location          VARCHAR(120),
    criticality_level VARCHAR(20)  NOT NULL
                      CHECK (criticality_level IN ('Low','Medium','High','Critical')),
    status            VARCHAR(30)  NOT NULL DEFAULT 'Active'
                      CHECK (status IN ('Active','Inactive','Under Maintenance'))
);

-- ---------------------------------------------------------------------------
-- Incidents (Service 3)   reporter -> users, asset -> assets, analyst -> users
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS incidents (
    incident_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    title                VARCHAR(150) NOT NULL,
    description          TEXT         NOT NULL,
    category             VARCHAR(40)  NOT NULL,
    severity             VARCHAR(20)  NOT NULL
                         CHECK (severity IN ('Low','Medium','High','Critical')),
    reporter_id          INTEGER      NOT NULL REFERENCES users(user_id),
    asset_id             INTEGER      REFERENCES assets(asset_id),
    assigned_analyst_id  INTEGER      REFERENCES users(user_id),
    status               VARCHAR(30)  NOT NULL DEFAULT 'Open'
                         CHECK (status IN ('Open','Under Investigation','Mitigated','Resolved','Closed')),
    creation_date        DATETIME     NOT NULL,
    resolution_date      DATETIME
);

-- ---------------------------------------------------------------------------
-- Investigation notes (Service 3)   one incident has many notes
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS investigation_notes (
    note_id             INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id         INTEGER  NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    analyst_id          INTEGER  NOT NULL REFERENCES users(user_id),
    note_content        TEXT     NOT NULL,
    creation_timestamp  DATETIME NOT NULL
);

-- ---------------------------------------------------------------------------
-- Logs (Service 5 table, written automatically by Services 1-3)
-- Append-only: the application never updates a log row.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS logs (
    log_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id           INTEGER      REFERENCES users(user_id),
    action_performed  VARCHAR(80)  NOT NULL,
    description       TEXT         NOT NULL,
    timestamp         DATETIME     NOT NULL,
    severity_level    VARCHAR(20)  NOT NULL DEFAULT 'Information'
                      CHECK (severity_level IN ('Information','Warning','Error','Critical')),
    related_service   VARCHAR(60)  NOT NULL
);

-- ---------------------------------------------------------------------------
-- Notifications (Service 8 table, written by Service 3 on incident assignment)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS notifications (
    notification_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id            INTEGER      NOT NULL REFERENCES users(user_id),
    title              VARCHAR(150) NOT NULL,
    message            TEXT         NOT NULL,
    notification_type  VARCHAR(40)  NOT NULL,
    severity_level     VARCHAR(20)  NOT NULL DEFAULT 'Medium',
    status             VARCHAR(10)  NOT NULL DEFAULT 'Unread' CHECK (status IN ('Unread','Read')),
    creation_date      DATETIME     NOT NULL,
    read_date          DATETIME
);

CREATE INDEX IF NOT EXISTS ix_assets_owner        ON assets(owner_id);
CREATE INDEX IF NOT EXISTS ix_incidents_reporter  ON incidents(reporter_id);
CREATE INDEX IF NOT EXISTS ix_incidents_analyst   ON incidents(assigned_analyst_id);
CREATE INDEX IF NOT EXISTS ix_incidents_asset     ON incidents(asset_id);
CREATE INDEX IF NOT EXISTS ix_notes_incident      ON investigation_notes(incident_id);
CREATE INDEX IF NOT EXISTS ix_logs_user           ON logs(user_id);
CREATE INDEX IF NOT EXISTS ix_notifications_user  ON notifications(user_id);
