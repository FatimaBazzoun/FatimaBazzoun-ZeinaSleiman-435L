"""Backup-first additive Threat table migration; existing records are never rewritten."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import sqlite3

try:
    from migrations.asset_management_migration import resolve_database_path
except ModuleNotFoundError:
    from asset_management_migration import resolve_database_path


CREATE_TABLE = """CREATE TABLE threat (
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
)"""
COLUMNS = {"id", "threat_type", "threat_value", "description", "severity", "source", "date_added"}


def schema_changes(connection):
    tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "user" not in tables:
        raise ValueError("Existing project User table required; refusing an unrelated database")
    if connection.execute("PRAGMA foreign_key_check").fetchall():
        raise ValueError("Existing foreign-key violations require manual review")
    if "threat" not in tables:
        if connection.execute("SELECT 1 FROM sqlite_master WHERE name='threat'").fetchone():
            raise ValueError("Existing object named threat is incompatible")
        return [CREATE_TABLE]
    columns = connection.execute("PRAGMA table_info(threat)").fetchall()
    if (not COLUMNS.issubset({row[1] for row in columns})
            or any(row[1] in COLUMNS - {"id"} and not row[3] for row in columns)
            or not any(row[1] == "id" and row[2].upper() == "INTEGER" and row[5] == 1 for row in columns)):
        raise ValueError("Existing Threat table is incompatible; refusing to overwrite it")
    unique_pair = False
    for index in connection.execute("PRAGMA index_list(threat)").fetchall():
        # SQLite-generated identifiers must be quoted, never interpolated as SQL fragments.
        quoted = '"' + index[1].replace('"', '""') + '"'
        if index[2] and not index[4] and [row[2] for row in connection.execute(f"PRAGMA index_info({quoted})")] == ["threat_type", "threat_value"]:
            unique_pair = True
    sql = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='threat'").fetchone()[0]
    compact = "".join(sql.lower().split())
    required_checks = (
        "check(threat_typein('ipaddress','domain','filehash','malwaresignature','otherindicators'))",
        "check(severityin('low','medium','high','critical'))",
    )
    if not unique_pair or any(check not in compact for check in required_checks):
        raise ValueError("Existing Threat uniqueness or allowed-value constraints are incompatible")
    return []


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
        backup = directory / f"{database.stem}-threat-intelligence-{stamp}.db"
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
