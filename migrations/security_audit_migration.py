"""Backup-first additive audit table, indexes and immutable-update trigger."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import sqlite3

try:
    from migrations.asset_management_migration import resolve_database_path
except ModuleNotFoundError:
    from asset_management_migration import resolve_database_path


CREATE_TABLE = """CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES user(id) ON DELETE RESTRICT,
    action VARCHAR(100) NOT NULL,
    description TEXT NOT NULL,
    timestamp DATETIME NOT NULL,
    severity VARCHAR(20) NOT NULL,
    related_service VARCHAR(100) NOT NULL,
    CONSTRAINT ck_audit_severity CHECK(severity IN ('Information','Warning','Error','Critical'))
)"""
CREATE_TRIGGER = """CREATE TRIGGER audit_log_immutable BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'Audit logs are immutable'); END"""
COLUMNS = {"id", "user_id", "action", "description", "timestamp", "severity", "related_service"}


def compact(sql):
    return "".join(sql.lower().split()).rstrip(";")


def schema_changes(connection):
    objects = {row[0]: (row[1], row[2]) for row in connection.execute("SELECT name,type,sql FROM sqlite_master")}
    if "user" not in objects or objects["user"][0] != "table":
        raise ValueError("Existing project User table required")
    if connection.execute("PRAGMA foreign_key_check").fetchall():
        raise ValueError("Existing foreign-key violations require manual review")
    changes = []
    if "audit_log" not in objects:
        changes.append(CREATE_TABLE)
    else:
        if objects["audit_log"][0] != "table":
            raise ValueError("Existing audit_log object is incompatible")
        columns = connection.execute("PRAGMA table_info(audit_log)").fetchall()
        sql = compact(objects["audit_log"][1])
        keys = {(row[3], row[2], row[4], row[6]) for row in connection.execute("PRAGMA foreign_key_list(audit_log)")}
        if (not COLUMNS.issubset({row[1] for row in columns})
                or any(row[1] in COLUMNS - {"id", "user_id"} and not row[3] for row in columns)
                or any(row[1] == "user_id" and row[3] for row in columns)
                or not any(row[1] == "id" and row[2].upper() == "INTEGER" and row[5] == 1 for row in columns)
                or ("user_id", "user", "id", "RESTRICT") not in keys
                or "autoincrement" not in sql
                or "check(severityin('information','warning','error','critical'))" not in sql):
            raise ValueError("Existing AuditLog schema is incompatible; refusing to overwrite it")
    for field in ("user_id", "timestamp"):
        name = "ix_audit_log_" + field
        if name not in objects:
            changes.append(f"CREATE INDEX {name} ON audit_log({field})")
        elif (objects[name][0] != "index"
              or [row[2] for row in connection.execute(f"PRAGMA index_info({name})")] != [field]
              or connection.execute("SELECT tbl_name FROM sqlite_master WHERE name=?", (name,)).fetchone()[0] != "audit_log"):
            raise ValueError(f"Existing index {name} is incompatible")
    if "audit_log_immutable" not in objects:
        changes.append(CREATE_TRIGGER)
    elif objects["audit_log_immutable"][0] != "trigger" or compact(objects["audit_log_immutable"][1]) != compact(CREATE_TRIGGER):
        raise ValueError("Existing audit immutability trigger is incompatible")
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
        backup = directory / f"{database.stem}-security-audit-{stamp}.db"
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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
