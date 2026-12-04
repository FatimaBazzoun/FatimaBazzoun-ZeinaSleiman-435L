"""Local-only additive migration tests; no live database is opened."""
from contextlib import closing
import hashlib
import sqlite3

import pytest
from migrations import asset_management_migration as migration


@pytest.fixture
def legacy(tmp_path):
    database = tmp_path / "legacy.db"
    with closing(sqlite3.connect(database)) as connection:
        connection.execute("CREATE TABLE user(id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT)")
        connection.execute("INSERT INTO user VALUES(1,'original_one','preserved-hash-one')")
        connection.execute("INSERT INTO user VALUES(2,'original_two','preserved-hash-two')")
        connection.execute("CREATE TABLE asset(id INTEGER PRIMARY KEY, name TEXT, asset_type TEXT, ip_address TEXT, department TEXT, owner TEXT, criticality TEXT, status TEXT)")
        for asset_id, department in enumerate(("Security", "SECURITY", "Platform", "Straße"), 1):
            connection.execute("INSERT INTO asset VALUES(?,?,'Server','198.51.100.1',?,'Legacy owner','High','Active')",
                               (asset_id, f"Existing {asset_id}", department))
        connection.execute("CREATE TABLE asset_history(id INTEGER PRIMARY KEY, asset_id INTEGER, action TEXT, timestamp DATETIME, user_id INTEGER, changes TEXT)")
        connection.execute("INSERT INTO asset_history VALUES(1,77,'deleted','2026-01-01',1,'legacy history')")
        connection.commit()
    return database


def original_rows(database):
    with closing(sqlite3.connect(database)) as connection:
        return (connection.execute("SELECT * FROM user ORDER BY id").fetchall(),
                connection.execute("SELECT id,name,asset_type,ip_address,department,owner,criticality,status FROM asset ORDER BY id").fetchall(),
                connection.execute("SELECT * FROM asset_history ORDER BY id").fetchall())


def test_additive_backup_preservation_relationships_and_idempotency(legacy):
    before = original_rows(legacy)
    changes, links, backup = migration.migrate_database(legacy)
    assert changes and links and backup.is_file()
    assert original_rows(legacy) == before == original_rows(backup)
    with closing(sqlite3.connect(backup)) as connection:
        assert "department_id" not in {row[1] for row in connection.execute("PRAGMA table_info(asset)")}
    with closing(sqlite3.connect(legacy)) as connection:
        assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
        assert connection.execute("SELECT COUNT(*) FROM department").fetchone()[0] == 3
        rows = connection.execute("SELECT department_id FROM asset ORDER BY id").fetchall()
        assert rows[0] == rows[1] and all(row[0] is not None for row in rows)
        assert any(row[2:5] == ("department", "department_id", "id")
                   for row in connection.execute("PRAGMA foreign_key_list(asset)"))
    assert migration.migrate_database(legacy) == ([], False, None)
    assert len(list(legacy.parent.joinpath("backups").glob("*.db"))) == 1


def test_readonly_dryrun_no_backup_or_changes(legacy):
    digest = hashlib.sha256(legacy.read_bytes()).digest()
    changes, links, backup = migration.migrate_database(legacy, dry_run=True)
    assert changes and links and backup is None
    assert hashlib.sha256(legacy.read_bytes()).digest() == digest
    assert not legacy.parent.joinpath("backups").exists()


@pytest.mark.parametrize("invalid", ["", " ", None, "a" * 101, "bad\ntext", "bad\x00text"])
def test_invalid_legacy_departments_refuse_without_changes(legacy, invalid):
    with closing(sqlite3.connect(legacy)) as connection:
        connection.execute("UPDATE asset SET department=? WHERE id=1", (invalid,))
        connection.commit()
    digest = hashlib.sha256(legacy.read_bytes()).digest()
    with pytest.raises(ValueError):
        migration.migrate_database(legacy)
    assert hashlib.sha256(legacy.read_bytes()).digest() == digest
    assert not legacy.parent.joinpath("backups").exists()


def test_failure_rolls_back_schema_and_retains_backup(legacy, monkeypatch):
    original = migration.schema_changes
    def broken_plan(connection):
        return original(connection) + ["CREATE INDEX forced_failure ON nonexistent_table(id)"]
    monkeypatch.setattr(migration, "schema_changes", broken_plan)
    before = original_rows(legacy)
    with pytest.raises(sqlite3.OperationalError):
        migration.migrate_database(legacy)
    assert original_rows(legacy) == before
    with closing(sqlite3.connect(legacy)) as connection:
        assert "department_id" not in {row[1] for row in connection.execute("PRAGMA table_info(asset)")}
        assert connection.execute("SELECT COUNT(*) FROM sqlite_master WHERE name='department'").fetchone()[0] == 0
    assert len(list(legacy.parent.joinpath("backups").glob("*.db"))) == 1


def test_incompatible_department_schema_is_not_overwritten(legacy):
    with closing(sqlite3.connect(legacy)) as connection:
        connection.execute("CREATE TABLE department(id INTEGER PRIMARY KEY, unrelated TEXT)")
        connection.execute("INSERT INTO department VALUES(5,'teammate data')")
        connection.commit()
    with pytest.raises(ValueError, match="incompatible"):
        migration.migrate_database(legacy)
    with closing(sqlite3.connect(legacy)) as connection:
        assert connection.execute("SELECT * FROM department").fetchall() == [(5, "teammate data")]


def test_missing_database_not_created(tmp_path):
    database = tmp_path / "missing.db"
    with pytest.raises(FileNotFoundError):
        migration.migrate_database(database)
    assert not database.exists()


def test_inconsistent_existing_link_is_not_reassigned(legacy):
    migration.migrate_database(legacy)
    with closing(sqlite3.connect(legacy)) as connection:
        connection.execute("UPDATE asset SET department_id=999 WHERE id=1")
        connection.commit()
    before = original_rows(legacy)
    with pytest.raises(ValueError, match="inconsistent"):
        migration.migrate_database(legacy)
    assert original_rows(legacy) == before
