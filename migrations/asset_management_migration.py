"""Backup-first, non-destructive schema migration for Asset Management.

This script deliberately uses SQLite ALTER TABLE / CREATE TABLE IF NOT EXISTS
only. It never drops, recreates, or copies over the source database.
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATABASE = PROJECT_ROOT / "instance" / "security.db"


def resolve_database_path() -> Path:
    """Resolve the local SQLite database without accepting non-SQLite URLs."""

    load_dotenv(PROJECT_ROOT / ".env")
    database_url = os.environ.get("SQLALCHEMY_DATABASE_URI")
    if not database_url or database_url == "sqlite:///security.db":
        return DEFAULT_DATABASE

    if not database_url.startswith("sqlite:///"):
        raise ValueError("This migration supports only a local SQLite database")

    sqlite_path = unquote(database_url.removeprefix("sqlite:///"))
    if sqlite_path in {":memory:", ""}:
        raise ValueError("A file-backed SQLite database is required for migration")

    candidate = Path(sqlite_path)
    if candidate.is_absolute():
        return candidate

    # Flask-SQLAlchemy resolves a relative sqlite:/// path under instance_path.
    return PROJECT_ROOT / "instance" / candidate


def create_backup(database_path: Path) -> Path:
    """Create a consistent SQLite backup before any schema-writing operation."""

    backup_directory = database_path.parent / "backups"
    backup_directory.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_path = backup_directory / f"{database_path.stem}-asset-management-{timestamp}.db"

    source_uri = f"{database_path.resolve().as_uri()}?mode=ro"
    source = sqlite3.connect(source_uri, uri=True)
    destination = sqlite3.connect(backup_path)
    try:
        source.backup(destination)
    finally:
        destination.close()
        source.close()
    return backup_path


def schema_changes(connection: sqlite3.Connection) -> list[str]:
    """Return only additive SQL statements required by the current schema."""

    tables = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
    }
    if "asset" not in tables:
        raise RuntimeError("The asset table does not exist; refusing to create a new database")
    if "user" not in tables:
        raise RuntimeError("The user table does not exist; refusing to add owner references")

    asset_columns = {
        row[1] for row in connection.execute("PRAGMA table_info(asset)")
    }
    statements = []
    if "operating_system" not in asset_columns:
        statements.append(
            "ALTER TABLE asset ADD COLUMN operating_system VARCHAR(100)"
        )
    if "location" not in asset_columns:
        statements.append("ALTER TABLE asset ADD COLUMN location VARCHAR(100)")
    if "owner_id" not in asset_columns:
        statements.append(
            "ALTER TABLE asset ADD COLUMN owner_id INTEGER "
            "REFERENCES user(id) ON DELETE RESTRICT"
        )

    statements.extend(
        [
            "CREATE INDEX IF NOT EXISTS ix_asset_owner_id ON asset(owner_id)",
            """
            CREATE TABLE IF NOT EXISTS asset_history (
                id INTEGER NOT NULL PRIMARY KEY,
                asset_id INTEGER NOT NULL,
                action VARCHAR(20) NOT NULL,
                timestamp DATETIME NOT NULL,
                user_id INTEGER NOT NULL,
                changes TEXT NOT NULL
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS ix_asset_history_asset_id_timestamp
            ON asset_history(asset_id, timestamp)
            """,
        ]
    )
    return statements


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Display required additive changes without creating a backup or writing schema changes.",
    )
    args = parser.parse_args()

    try:
        database_path = resolve_database_path()
        if not database_path.is_file():
            raise FileNotFoundError(f"Database not found: {database_path}")

        connection = sqlite3.connect(database_path)
        try:
            connection.execute("PRAGMA foreign_keys = ON")
            changes = schema_changes(connection)
            # The fixed CREATE statements are harmless no-ops when objects exist;
            # report only missing columns as actual schema changes for clarity.
            column_changes = [
                statement for statement in changes if statement.startswith("ALTER TABLE")
            ]
            if args.dry_run:
                print("Database:", database_path)
                print("Required column changes:", column_changes or "none")
                return 0

            backup_path = create_backup(database_path)
            connection.execute("BEGIN IMMEDIATE")
            for statement in changes:
                connection.execute(statement)
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

        print("Database:", database_path)
        print("Backup created:", backup_path)
        if column_changes:
            print("Applied additive column changes:")
            for statement in column_changes:
                print("-", statement)
        else:
            print("Schema already contained required Asset Management columns.")
        print("Asset history table and indexes verified.")
        return 0
    except Exception as error:
        print(f"Migration failed without replacing the database: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
