"""Migration preservation checks run only against temporary SQLite files."""

from pathlib import Path
import sqlite3

import pytest

from migrations import user_identity_migration as migration


@pytest.fixture()
def legacy_database(tmp_path):
    path = tmp_path / "legacy.db"
    with sqlite3.connect(path) as connection:
        connection.executescript("""
            CREATE TABLE user (
                id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
                role TEXT NOT NULL, account_status TEXT NOT NULL
            );
            CREATE TABLE asset (
                id INTEGER PRIMARY KEY, owner_id INTEGER REFERENCES user(id) ON DELETE RESTRICT
            );
            CREATE TABLE asset_history (
                id INTEGER PRIMARY KEY, asset_id INTEGER, user_id INTEGER, changes TEXT
            );
            INSERT INTO user VALUES (1, 'LegacyUser', 'legacy@example.test',
                                    'test-fixture-hash-placeholder', 'Auditor', 'Active');
            INSERT INTO asset VALUES (1, 1);
            INSERT INTO asset_history VALUES (1, 1, 1, '{}');
        """)
    return path


def records(path):
    with sqlite3.connect(Path(path).as_uri() + "?mode=ro", uri=True) as connection:
        return {
            "users": connection.execute("SELECT id,username,email,password_hash,role,account_status FROM user").fetchall(),
            "assets": connection.execute("SELECT * FROM asset").fetchall(),
            "history": connection.execute("SELECT * FROM asset_history").fetchall(),
        }


def test_migration_backs_up_before_additive_schema_and_preserves_every_record(legacy_database):
    before = records(legacy_database)
    changes, backup = migration.migrate_database(legacy_database)
    assert len(changes) == 4
    assert backup.is_file()
    assert records(backup) == before
    assert records(legacy_database) == before
    with sqlite3.connect(legacy_database) as connection:
        assert connection.execute("SELECT created_at,last_login_at FROM user").fetchone() == (None, None)
        assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
        assert "created_at" not in {row[1] for row in sqlite3.connect(backup).execute("PRAGMA table_info(user)")}
        for column in ("username", "email"):
            row = list(before["users"][0])
            row[0] = 2
            row[1] = "DifferentUsername"
            row[2] = "different@example.test"
            row[1 if column == "username" else 2] = before["users"][0][1 if column == "username" else 2].upper()
            with pytest.raises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO user(id,username,email,password_hash,role,account_status) VALUES(?,?,?,?,?,?)", row)
            connection.rollback()
    assert migration.migrate_database(legacy_database) == ([], None)


def test_dry_run_writes_nothing(legacy_database):
    content = legacy_database.read_bytes()
    changes, backup = migration.migrate_database(legacy_database, dry_run=True)
    assert len(changes) == 4
    assert backup is None
    assert legacy_database.read_bytes() == content
    assert not (legacy_database.parent / "backups").exists()


@pytest.mark.parametrize("column", ("username", "email"))
def test_legacy_case_collisions_abort_without_changing_data(legacy_database, column):
    with sqlite3.connect(legacy_database) as connection:
        username = "LEGACYUSER" if column == "username" else "new_user"
        email = "LEGACY@EXAMPLE.TEST" if column == "email" else "new@example.test"
        connection.execute("INSERT INTO user VALUES (2,?,?, 'test-placeholder','Auditor','Active')", (username, email))
    before = records(legacy_database)
    with pytest.raises(ValueError, match="conflicts"):
        migration.migrate_database(legacy_database)
    assert records(legacy_database) == before
    assert not (legacy_database.parent / "backups").exists()


def test_failure_rolls_back_schema_and_retains_backup(legacy_database, monkeypatch):
    original = migration.schema_changes
    calls = 0

    def interrupted(connection):
        nonlocal calls
        calls += 1
        changes = original(connection)
        return changes if calls == 1 else changes + ["INVALID SQL"]

    monkeypatch.setattr(migration, "schema_changes", interrupted)
    before = records(legacy_database)
    with pytest.raises(sqlite3.OperationalError):
        migration.migrate_database(legacy_database)
    with sqlite3.connect(legacy_database) as connection:
        assert "created_at" not in {row[1] for row in connection.execute("PRAGMA table_info(user)")}
    assert records(legacy_database) == before
    assert len(list((legacy_database.parent / "backups").glob("*.db"))) == 1


def test_missing_database_is_not_created(tmp_path):
    path = tmp_path / "missing.db"
    with pytest.raises(FileNotFoundError):
        migration.migrate_database(path)
    assert not path.exists()


def test_existing_timestamps_are_preserved(legacy_database):
    with sqlite3.connect(legacy_database) as connection:
        connection.execute("ALTER TABLE user ADD COLUMN created_at DATETIME")
        connection.execute("ALTER TABLE user ADD COLUMN last_login_at DATETIME")
        connection.execute("UPDATE user SET created_at='2025-01-02 03:04:05',last_login_at='2025-02-03 04:05:06'")
    migration.migrate_database(legacy_database)
    with sqlite3.connect(legacy_database) as connection:
        assert connection.execute("SELECT created_at,last_login_at FROM user").fetchone() == (
            "2025-01-02 03:04:05", "2025-02-03 04:05:06")
