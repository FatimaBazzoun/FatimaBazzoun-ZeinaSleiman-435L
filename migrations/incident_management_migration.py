"""Backup-first Incident/InvestigationNote tables; never replace existing data."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import sqlite3

try:
    from migrations.asset_management_migration import resolve_database_path
except ModuleNotFoundError:
    from asset_management_migration import resolve_database_path


TABLES = {
    "incident": """CREATE TABLE incident (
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
    )""",
    "investigation_note": """CREATE TABLE investigation_note (
        id INTEGER PRIMARY KEY,
        incident_id INTEGER NOT NULL REFERENCES incident(id) ON DELETE RESTRICT,
        analyst_id INTEGER NOT NULL REFERENCES user(id) ON DELETE RESTRICT,
        content TEXT NOT NULL,
        created_at DATETIME NOT NULL
    )""",
}
COLUMNS = {
    "incident": {"id", "title", "description", "category", "severity", "reporter_id", "asset_id",
                 "assigned_analyst_id", "status", "created_at", "resolved_at"},
    "investigation_note": {"id", "incident_id", "analyst_id", "content", "created_at"},
}
FOREIGN_KEYS = {
    "incident": {("reporter_id", "user", "id", "RESTRICT"), ("asset_id", "asset", "id", "RESTRICT"),
                 ("assigned_analyst_id", "user", "id", "RESTRICT")},
    "investigation_note": {("incident_id", "incident", "id", "RESTRICT"), ("analyst_id", "user", "id", "RESTRICT")},
}


def schema_changes(connection):
    tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not {"user", "asset"}.issubset(tables):
        raise ValueError("Existing User and Asset tables required")
    if connection.execute("PRAGMA foreign_key_check").fetchall():
        raise ValueError("Existing foreign-key violations require manual review")
    changes = []
    for table, sql in TABLES.items():
        if table not in tables:
            changes.append(sql)
        else:
            columns = connection.execute(f"PRAGMA table_info({table})").fetchall()
            if not COLUMNS[table].issubset({row[1] for row in columns}):
                raise ValueError(f"Existing {table} table is incompatible; refusing to overwrite it")
            required = COLUMNS[table] - {"id", "assigned_analyst_id", "resolved_at"}
            if any(row[1] in required and not row[3] for row in columns):
                raise ValueError(f"Existing {table} required-field constraints are incompatible")
            foreign_keys = {(row[3], row[2], row[4], row[6]) for row in connection.execute(f"PRAGMA foreign_key_list({table})")}
            if not FOREIGN_KEYS[table].issubset(foreign_keys):
                raise ValueError(f"Existing {table} references are incompatible")
        fields = ("reporter_id", "asset_id", "assigned_analyst_id") if table == "incident" else ("incident_id", "analyst_id")
        for field in fields:
            name = f"ix_{table}_{field}"
            index = connection.execute("SELECT name FROM sqlite_master WHERE type='index' AND name=?", (name,)).fetchone()
            if index is None:
                changes.append(f"CREATE INDEX {name} ON {table}({field})")
            elif [row[2] for row in connection.execute(f"PRAGMA index_info({name})")] != [field]:
                raise ValueError(f"Existing index {name} is incompatible")
    return changes


def migrate_database(database, *, dry_run=False):
    database = Path(database).resolve()
    if not database.is_file():
        raise FileNotFoundError("Existing database required; refusing to create one")
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as source:
        changes = schema_changes(source)
        if dry_run or not changes:
            return changes, None
        backup_directory = database.parent / "backups"
        backup_directory.mkdir(exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        backup = backup_directory / f"{database.stem}-incident-management-{stamp}.db"
        with closing(sqlite3.connect(backup)) as destination:
            source.backup(destination)
    connection = sqlite3.connect(database.as_uri() + "?mode=rw", uri=True)
    try:
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("BEGIN IMMEDIATE")
        for statement in schema_changes(connection):
            connection.execute(statement)
        if connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("Integrity check failed; rolling back migration")
        if connection.execute("PRAGMA foreign_key_check").fetchall():
            raise ValueError("Foreign-key check failed; rolling back migration")
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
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
