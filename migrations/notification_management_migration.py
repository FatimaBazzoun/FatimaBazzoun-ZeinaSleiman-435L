"""Backup-first additive in-app Notification table; never rewrite existing rows."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import sqlite3

try:
    from migrations.asset_management_migration import resolve_database_path
except ModuleNotFoundError:
    from asset_management_migration import resolve_database_path


CREATE_TABLE = """CREATE TABLE notification (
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
)"""
COLUMNS = {"id", "user_id", "title", "message", "notification_type", "severity", "status", "created_at", "read_at"}
CHECKS = ("notification_typein('incidentassignment','securityalert','systemnotification','threatalert','vulnerabilityalert')",
          "severityin('low','medium','high','critical')", "statusin('unread','read')",
          "(status='read')=(read_atisnotnull)", "read_atisnullorread_at>=created_at")


def schema_changes(connection):
    objects = {row[0]: (row[1], row[2]) for row in connection.execute("SELECT name,type,sql FROM sqlite_master")}
    if not all(name in objects and objects[name][0] == "table" for name in ("user", "audit_log")):
        raise ValueError("Existing User and AuditLog tables required")
    if connection.execute("PRAGMA foreign_key_check").fetchall():
        raise ValueError("Existing foreign-key violations require manual review")
    changes = []
    if "notification" not in objects:
        changes.append(CREATE_TABLE)
    else:
        if objects["notification"][0] != "table":
            raise ValueError("Existing notification object is incompatible")
        columns = connection.execute("PRAGMA table_info(notification)").fetchall()
        sql = "".join(objects["notification"][1].lower().split())
        references = {(row[3], row[2], row[4], row[6]) for row in connection.execute("PRAGMA foreign_key_list(notification)")}
        if (not COLUMNS.issubset({row[1] for row in columns})
                or any(row[1] in COLUMNS - {"id", "read_at"} and not row[3] for row in columns)
                or not any(row[1] == "id" and row[2].upper() == "INTEGER" and row[5] == 1 for row in columns)
                or ("user_id", "user", "id", "RESTRICT") not in references
                or any("check(" + check + ")" not in sql for check in CHECKS)):
            raise ValueError("Existing Notification schema is incompatible; refusing to overwrite it")
    name = "ix_notification_user_id"
    if name not in objects:
        changes.append("CREATE INDEX ix_notification_user_id ON notification(user_id)")
    elif (objects[name][0] != "index"
          or [row[2] for row in connection.execute("PRAGMA index_info(ix_notification_user_id)")] != ["user_id"]
          or connection.execute("SELECT tbl_name FROM sqlite_master WHERE name=?", (name,)).fetchone()[0] != "notification"):
        raise ValueError("Existing index ix_notification_user_id is incompatible")
    return changes


def migrate_database(database, *, dry_run=False):
    database = Path(database).resolve()
    if not database.is_file():
        raise FileNotFoundError("Existing database required; refusing to create one")
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as source:
        changes = schema_changes(source)
        if dry_run or not changes:
            return changes, None
        directory = database.parent / "backups"
        directory.mkdir(exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        backup = directory / f"{database.stem}-notification-management-{stamp}.db"
        with closing(sqlite3.connect(backup)) as destination:
            source.backup(destination)
    with closing(sqlite3.connect(database.as_uri() + "?mode=rw", uri=True)) as target:
        try:
            target.execute("PRAGMA foreign_keys=ON")
            target.execute("BEGIN IMMEDIATE")
            for statement in schema_changes(target):
                target.execute(statement)
            if target.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("Integrity check failed; rolling back")
            if target.execute("PRAGMA foreign_key_check").fetchall():
                raise ValueError("Foreign-key check failed; rolling back")
            target.commit()
        except Exception:
            target.rollback()
            raise
    return changes, backup


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path)
    parser.add_argument("--dry-run", action="store_true")
    arguments = parser.parse_args()
    try:
        database = arguments.database or resolve_database_path()
        changes, backup = migrate_database(database, dry_run=arguments.dry_run)
    except (ValueError, OSError, sqlite3.Error) as error:
        parser.exit(1, f"Migration refused: {error}\n")
    print("Database:", database)
    print("Mode:", "read-only dry run" if arguments.dry_run else "additive migration")
    print("Backup:", backup or "not needed (no writes)")
    for statement in changes:
        print(statement)


if __name__ == "__main__":
    main()
