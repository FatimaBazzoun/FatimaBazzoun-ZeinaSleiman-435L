"""Local-only additive migration checks using disposable files."""
from contextlib import closing
import hashlib
import sqlite3

import pytest
from migrations import threat_intelligence_migration as migration


@pytest.fixture
def legacy(tmp_path):
    path = tmp_path / "existing.db"
    with closing(sqlite3.connect(path)) as connection:
        connection.executescript("""
            CREATE TABLE user(id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT);
            INSERT INTO user VALUES(1,'original','preserved-hash');
            CREATE TABLE asset(id INTEGER PRIMARY KEY, owner_id INTEGER REFERENCES user(id), name TEXT);
            INSERT INTO asset VALUES(1,1,'preserved asset');
            CREATE TABLE asset_history(id INTEGER PRIMARY KEY,asset_id INTEGER,changes TEXT);
            INSERT INTO asset_history VALUES(1,99,'preserved history');
            CREATE TABLE incident(id INTEGER PRIMARY KEY,reporter_id INTEGER REFERENCES user(id));
            INSERT INTO incident VALUES(1,1);
        """)
    return path


def original_state(path):
    with closing(sqlite3.connect(path)) as connection:
        return {table: connection.execute(f"SELECT * FROM {table} ORDER BY id").fetchall()
                for table in ("user", "asset", "asset_history", "incident")}


def test_backup_preserves_all_records_and_idempotency(legacy):
    before = original_state(legacy)
    changes, backup = migration.migrate_database(legacy)
    assert len(changes) == 1 and backup.is_file()
    assert original_state(legacy) == original_state(backup) == before
    assert migration.migrate_database(legacy) == ([], None)
    with closing(sqlite3.connect(legacy)) as connection:
        assert {row[1] for row in connection.execute("PRAGMA table_info(threat)")} == migration.COLUMNS
        assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    assert len(list((legacy.parent / "backups").glob("*.db"))) == 1


def test_readonly_dryrun_has_no_side_effects(legacy):
    digest = hashlib.sha256(legacy.read_bytes()).digest()
    changes, backup = migration.migrate_database(legacy, dry_run=True)
    assert len(changes) == 1 and backup is None
    assert hashlib.sha256(legacy.read_bytes()).digest() == digest
    assert not (legacy.parent / "backups").exists()


def test_preserves_existing_threat_rows(legacy):
    migration.migrate_database(legacy)
    with closing(sqlite3.connect(legacy)) as connection:
        connection.execute("INSERT INTO threat VALUES(1,'Domain','existing.test','Original','Low','Original source','2026-01-01')")
        connection.commit()
    digest = hashlib.sha256(legacy.read_bytes()).digest()
    assert migration.migrate_database(legacy) == ([], None)
    assert hashlib.sha256(legacy.read_bytes()).digest() == digest


@pytest.mark.parametrize("ddl", [
    "CREATE TABLE threat(id INTEGER PRIMARY KEY, teammate_data TEXT)",
    migration.CREATE_TABLE.replace("UNIQUE(threat_type, threat_value)", "UNIQUE(description, source)"),
    migration.CREATE_TABLE.replace("source VARCHAR(200) NOT NULL", "source VARCHAR(200)"),
    migration.CREATE_TABLE.replace("'Critical'", "'Urgent'"),
    "CREATE VIEW threat AS SELECT id FROM user",
])
def test_refuses_incompatible_objects_without_writes(legacy, ddl):
    with closing(sqlite3.connect(legacy)) as connection:
        connection.execute(ddl)
        connection.commit()
    digest = hashlib.sha256(legacy.read_bytes()).digest()
    with pytest.raises(ValueError, match="incompatible"):
        migration.migrate_database(legacy)
    assert hashlib.sha256(legacy.read_bytes()).digest() == digest
    assert not (legacy.parent / "backups").exists()


def test_existing_fk_violation_refused(legacy):
    with closing(sqlite3.connect(legacy)) as connection:
        connection.execute("UPDATE asset SET owner_id=999")
        connection.commit()
    digest = hashlib.sha256(legacy.read_bytes()).digest()
    with pytest.raises(ValueError, match="foreign-key"):
        migration.migrate_database(legacy)
    assert hashlib.sha256(legacy.read_bytes()).digest() == digest


def test_failure_rolls_back_new_table_but_retains_backup(legacy, monkeypatch):
    original = migration.schema_changes
    monkeypatch.setattr(migration, "schema_changes", lambda conn: original(conn) + ["CREATE INDEX failed ON nonexistent(id)"])
    before = original_state(legacy)
    with pytest.raises(sqlite3.OperationalError):
        migration.migrate_database(legacy)
    assert original_state(legacy) == before
    with closing(sqlite3.connect(legacy)) as connection:
        assert connection.execute("SELECT name FROM sqlite_master WHERE name='threat'").fetchone() is None
    assert len(list((legacy.parent / "backups").glob("*.db"))) == 1


def test_missing_database_not_created(tmp_path):
    path = tmp_path / "missing.db"
    with pytest.raises(FileNotFoundError):
        migration.migrate_database(path)
    assert not path.exists()


def test_unrelated_database_is_not_modified(tmp_path):
    path = tmp_path / "unrelated.db"
    with closing(sqlite3.connect(path)) as connection:
        connection.execute("CREATE TABLE unrelated(id INTEGER)")
    with pytest.raises(ValueError, match="User table required"):
        migration.migrate_database(path)


def test_orm_schema_is_recognized_as_compatible(tmp_path):
    # Separate process avoids replacing the shared isolated Flask engine.
    import os
    import secrets
    import subprocess
    import sys
    path = tmp_path / "orm.db"
    result = subprocess.run([sys.executable, "-c", "from app import app,db\nwith app.app_context(): db.create_all()"],
                            env=dict(os.environ, SQLALCHEMY_DATABASE_URI="sqlite:///" + path.as_posix(), JWT_SECRET_KEY=secrets.token_urlsafe(32)),
                            capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stderr
    assert migration.migrate_database(path) == ([], None)
