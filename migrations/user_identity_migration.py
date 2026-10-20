"""Add only User activity columns and case-insensitive uniqueness indexes.

No historical values are backfilled. Conflicting legacy usernames/emails cause
a refusal, never an automatic rename or deletion. A consistent SQLite backup is
created before every actual schema change.
"""

import argparse
import os
from pathlib import Path
import sqlite3
from datetime import datetime, timezone
from urllib.parse import unquote

from dotenv import load_dotenv


ROOT = Path(__file__).resolve().parents[1]


def resolve_database_path():
    load_dotenv(ROOT / ".env")
    url = os.environ.get("SQLALCHEMY_DATABASE_URI", "sqlite:///security.db")
    if not url.startswith("sqlite:///") or url == "sqlite:///:memory:":
        raise ValueError("A file-backed SQLite database is required")
    raw_path = unquote(url[len("sqlite:///"):])
    if not raw_path:
        raise ValueError("Database path is empty")
    path = Path(raw_path)
    return path if path.is_absolute() else ROOT / "instance" / path


def schema_changes(connection):
    columns = {row[1] for row in connection.execute("PRAGMA table_info(user)")}
    if not {"id", "username", "email"}.issubset(columns):
        raise ValueError("Existing User table required; refusing to create a database")
    changes = []
    for column in ("created_at", "last_login_at"):
        if column not in columns:
            changes.append(f"ALTER TABLE user ADD COLUMN {column} DATETIME")
    for column in ("username", "email"):
        conflicts = connection.execute(
            f"SELECT COUNT(*) FROM (SELECT lower({column}) FROM user "
            f"GROUP BY lower({column}) HAVING COUNT(*) > 1)"
        ).fetchone()[0]
        if conflicts:
            raise ValueError(f"Existing case-insensitive {column} conflicts; no records changed")
        name = f"ux_user_{column}_ci"
        existing = connection.execute(
            "SELECT sql FROM sqlite_master WHERE type='index' AND name=?", (name,)
        ).fetchone()
        expected = f"CREATE UNIQUE INDEX {name} ON user (lower({column}))"
        if existing:
            normalized = "".join((existing[0] or "").lower().split())
            if normalized != "".join(expected.lower().split()):
                raise ValueError(f"Existing index {name} has an unexpected definition")
        else:
            changes.append(expected)
    return changes


def migrate_database(path, *, dry_run=False):
    path = Path(path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Existing database required: {path}")
    # Even dry-run uses mode=ro, so a typo cannot silently create a new file.
    with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as source:
        changes = schema_changes(source)
        if dry_run or not changes:
            return changes, None
        backup_directory = path.parent / "backups"
        backup_directory.mkdir(exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        backup = backup_directory / f"{path.stem}-user-identity-{stamp}.db"
        with sqlite3.connect(backup) as destination:
            source.backup(destination)
    connection = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)
    try:
        connection.execute("BEGIN IMMEDIATE")
        # Check again under the SQLite write lock to reject races safely.
        for statement in schema_changes(connection):
            connection.execute(statement)
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
    return changes, backup


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, help="Explicit existing SQLite database")
    parser.add_argument("--dry-run", action="store_true")
    arguments = parser.parse_args()
    try:
        path = arguments.database or resolve_database_path()
        changes, backup = migrate_database(path, dry_run=arguments.dry_run)
    except (ValueError, OSError, sqlite3.Error) as error:
        parser.exit(1, f"Migration refused: {error}\n")
    print("Database:", path)
    print("Mode:", "read-only dry run" if arguments.dry_run else "additive migration")
    print("Backup:", backup or "not needed (no writes)")
    for statement in changes:
        print(statement)
    if not changes:
        print("User schema already compatible; no changes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
