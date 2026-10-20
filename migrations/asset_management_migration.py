"""Backup-first additive Asset migration. Never drop or rebuild existing tables."""

import argparse
from contextlib import closing
from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3
from urllib.parse import unquote

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def resolve_database_path():
    load_dotenv(PROJECT_ROOT / ".env")
    url = os.environ.get("SQLALCHEMY_DATABASE_URI", "sqlite:///security.db")
    if not url.startswith("sqlite:///") or url == "sqlite:///:memory:":
        raise ValueError("A file-backed SQLite database is required")
    path = Path(unquote(url[len("sqlite:///"):]))
    return path if path.is_absolute() else PROJECT_ROOT / "instance" / path


def schema_changes(connection):
    tables = {row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    if not {"asset", "user"}.issubset(tables):
        raise ValueError("Existing Asset and User tables required")
    columns = {row[1] for row in connection.execute("PRAGMA table_info(asset)")}
    if not {"id", "department"}.issubset(columns):
        raise ValueError("Existing Asset schema is incompatible")
    changes = []
    if "department" not in tables:
        changes.append("CREATE TABLE department (id INTEGER PRIMARY KEY, name VARCHAR(100) NOT NULL, name_key VARCHAR(200) NOT NULL UNIQUE)")
    else:
        department_columns = {row[1] for row in connection.execute("PRAGMA table_info(department)")}
        if not {"id", "name", "name_key"}.issubset(department_columns):
            raise ValueError("Existing Department table has an incompatible schema")
        for name, key in connection.execute("SELECT name, name_key FROM department"):
            if not isinstance(name, str) or key != name.strip().casefold():
                raise ValueError("Existing Department identity is inconsistent")
    optional = {
        "operating_system": "VARCHAR(100)",
        "location": "VARCHAR(100)",
        "owner_id": "INTEGER REFERENCES user(id) ON DELETE RESTRICT",
        "department_id": "INTEGER REFERENCES department(id) ON DELETE RESTRICT",
    }
    for column, definition in optional.items():
        if column not in columns:
            changes.append(f"ALTER TABLE asset ADD COLUMN {column} {definition}")
    if "asset_history" not in tables:
        changes.append("CREATE TABLE asset_history (id INTEGER PRIMARY KEY, asset_id INTEGER NOT NULL, action VARCHAR(20) NOT NULL, timestamp DATETIME NOT NULL, user_id INTEGER NOT NULL, changes TEXT NOT NULL)")
    indices = {row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='index'")}
    for name, table, fields in (
        ("ix_asset_owner_id", "asset", "owner_id"),
        ("ix_asset_department_id", "asset", "department_id"),
        ("ix_asset_history_asset_id_timestamp", "asset_history", "asset_id, timestamp"),
    ):
        if name not in indices:
            changes.append(f"CREATE INDEX {name} ON {table}({fields})")
    return changes


def department_rows(connection):
    columns = {row[1] for row in connection.execute("PRAGMA table_info(asset)")}
    relation = "department_id" if "department_id" in columns else "NULL"
    rows = connection.execute(f"SELECT id, department, {relation} FROM asset").fetchall()
    for _, text, _ in rows:
        if (not isinstance(text, str) or not text.strip() or len(text.strip()) > 100
                or any(ord(c) < 32 or ord(c) == 127 for c in text)):
            raise ValueError("Invalid legacy department; review manually before migration")
    return rows


def missing_department_links(connection):
    rows = department_rows(connection)
    if any(department_id is None for _, _, department_id in rows):
        return True
    for _, text, department_id in rows:
        match = connection.execute(
            "SELECT name_key FROM department WHERE id=?", (department_id,)).fetchone()
        if match is None or match[0] != text.strip().casefold():
            raise ValueError("Existing Asset/Department relationship is inconsistent")
    return False


def migrate_database(database, *, dry_run=False):
    database = Path(database).resolve()
    if not database.is_file():
        raise FileNotFoundError("Existing database required; refusing to create one")
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as source:
        changes = schema_changes(source)
        links_needed = missing_department_links(source)
        if dry_run or not (changes or links_needed):
            return changes, links_needed, None
        backup_directory = database.parent / "backups"
        backup_directory.mkdir(exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        backup = backup_directory / f"{database.stem}-asset-management-{stamp}.db"
        with closing(sqlite3.connect(backup)) as destination:
            source.backup(destination)
    connection = sqlite3.connect(database.as_uri() + "?mode=rw", uri=True)
    try:
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("BEGIN IMMEDIATE")
        original_fk = connection.execute("PRAGMA foreign_key_check").fetchall()
        for statement in schema_changes(connection):
            connection.execute(statement)
        for asset_id, text, department_id in department_rows(connection):
            if department_id is not None:
                match = connection.execute("SELECT name_key FROM department WHERE id=?", (department_id,)).fetchone()
                if match is None or match[0] != text.strip().casefold():
                    raise ValueError("Existing Asset/Department relationship is inconsistent")
                continue
            key = text.strip().casefold()
            connection.execute("INSERT INTO department (name, name_key) VALUES (?, ?) ON CONFLICT(name_key) DO NOTHING",
                               (text.strip(), key))
            department_id = connection.execute("SELECT id FROM department WHERE name_key=?", (key,)).fetchone()[0]
            connection.execute("UPDATE asset SET department_id=? WHERE id=? AND department_id IS NULL",
                               (department_id, asset_id))
        if connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("Database integrity check failed")
        if original_fk != connection.execute("PRAGMA foreign_key_check").fetchall():
            raise ValueError("Migration introduced a foreign-key violation")
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
    return changes, links_needed, backup


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    try:
        database = args.database or resolve_database_path()
        changes, links, backup = migrate_database(database, dry_run=args.dry_run)
    except (ValueError, OSError, sqlite3.Error) as error:
        parser.exit(1, f"Migration refused: {error}\n")
    print("Database:", database)
    print("Mode:", "read-only dry run" if args.dry_run else "additive migration")
    print("Backup:", backup or "not needed (no writes)")
    for statement in changes:
        print(statement)
    print("Legacy department links:", "pending in dry run" if args.dry_run and links else "verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
