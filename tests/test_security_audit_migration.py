"""Local-only audit migration safety checks using disposable database files."""
from contextlib import closing
import hashlib
import os
import secrets
import sqlite3
import subprocess
import sys

import pytest
from migrations import security_audit_migration as migration


@pytest.fixture
def legacy(tmp_path):
    path = tmp_path / "existing.db"
    with closing(sqlite3.connect(path)) as connection:
        connection.executescript("""
            CREATE TABLE user(id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT);
            INSERT INTO user VALUES(1,'existing','unchanged-password-hash');
            CREATE TABLE asset(id INTEGER PRIMARY KEY,name TEXT,owner_id INTEGER REFERENCES user(id));
            INSERT INTO asset VALUES(1,'Existing asset',1);
            CREATE TABLE asset_history(id INTEGER PRIMARY KEY,changes TEXT);
            INSERT INTO asset_history VALUES(1,'Preserved');
            CREATE TABLE incident(id INTEGER PRIMARY KEY,asset_id INTEGER REFERENCES asset(id));
            INSERT INTO incident VALUES(1,1);
            CREATE TABLE investigation_note(id INTEGER PRIMARY KEY,content TEXT);
            INSERT INTO investigation_note VALUES(1,'Existing note');
            CREATE TABLE threat(id INTEGER PRIMARY KEY,threat_value TEXT);
            INSERT INTO threat VALUES(1,'preserved.example.test');
        """)
    return path


def snapshot(path):
    with closing(sqlite3.connect(path)) as connection:
        return {name: connection.execute(f"SELECT * FROM {name} ORDER BY id").fetchall()
                for name in ("user", "asset", "asset_history", "incident", "investigation_note", "threat")}


def test_backup_preservation_idempotency_schema_and_constraints(legacy):
    before = snapshot(legacy)
    changes, backup = migration.migrate_database(legacy)
    assert len(changes) == 4 and backup.is_file()
    assert snapshot(legacy) == snapshot(backup) == before
    with closing(sqlite3.connect(legacy)) as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        assert {row[1] for row in connection.execute("PRAGMA table_info(audit_log)")} == migration.COLUMNS
        connection.execute("INSERT INTO audit_log(user_id,action,description,timestamp,severity,related_service) VALUES(1,'REAL','Recorded','2026-01-01','Information','Test')")
        connection.commit()
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            connection.execute("UPDATE audit_log SET description='tampered'")
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM user WHERE id=1")
        connection.rollback()
        assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    digest = hashlib.sha256(legacy.read_bytes()).digest()
    assert migration.migrate_database(legacy) == ([], None)
    assert hashlib.sha256(legacy.read_bytes()).digest() == digest
    assert len(list((legacy.parent / "backups").glob("*.db"))) == 1


def test_readonly_dryrun(legacy):
    digest = hashlib.sha256(legacy.read_bytes()).digest()
    changes, backup = migration.migrate_database(legacy, dry_run=True)
    assert len(changes) == 4 and backup is None
    assert hashlib.sha256(legacy.read_bytes()).digest() == digest
    assert not (legacy.parent / "backups").exists()


@pytest.mark.parametrize("ddl", ["CREATE TABLE audit_log(id INTEGER PRIMARY KEY, teammate_data TEXT)",
    migration.CREATE_TABLE.replace("AUTOINCREMENT", ""),
    migration.CREATE_TABLE.replace("ON DELETE RESTRICT", "ON DELETE SET NULL"),
    migration.CREATE_TABLE.replace("user_id INTEGER", "user_id INTEGER NOT NULL"),
    migration.CREATE_TABLE.replace("'Critical'", "'Urgent'"),
    "CREATE VIEW audit_log AS SELECT id FROM user"])
def test_refuses_incompatible_existing_objects_without_changes(legacy, ddl):
    with closing(sqlite3.connect(legacy)) as connection:
        connection.execute(ddl)
        connection.commit()
    digest = hashlib.sha256(legacy.read_bytes()).digest()
    with pytest.raises(ValueError, match="incompatible"):
        migration.migrate_database(legacy)
    assert hashlib.sha256(legacy.read_bytes()).digest() == digest


def test_rejects_wrong_existing_trigger(legacy):
    migration.migrate_database(legacy)
    with closing(sqlite3.connect(legacy)) as connection:
        connection.execute("DROP TRIGGER audit_log_immutable")
        connection.execute("CREATE TRIGGER audit_log_immutable AFTER UPDATE ON audit_log BEGIN SELECT 1; END")
        connection.commit()
    with pytest.raises(ValueError, match="trigger is incompatible"):
        migration.migrate_database(legacy)


def test_rejects_wrong_index(legacy):
    migration.migrate_database(legacy)
    with closing(sqlite3.connect(legacy)) as connection:
        connection.execute("DROP INDEX ix_audit_log_user_id")
        connection.execute("CREATE INDEX ix_audit_log_user_id ON audit_log(action)")
        connection.commit()
    with pytest.raises(ValueError, match="index"):
        migration.migrate_database(legacy)


def test_failure_rolls_back_all_ddl_and_retains_backup(legacy, monkeypatch):
    original = migration.schema_changes
    monkeypatch.setattr(migration, "schema_changes", lambda conn: original(conn) + ["CREATE INDEX failed ON absent(id)"])
    with pytest.raises(sqlite3.OperationalError):
        migration.migrate_database(legacy)
    with closing(sqlite3.connect(legacy)) as connection:
        assert connection.execute("SELECT name FROM sqlite_master WHERE name='audit_log'").fetchone() is None
    assert len(list((legacy.parent / "backups").glob("*.db"))) == 1


def test_missing_database_not_created(tmp_path):
    path = tmp_path / "missing.db"
    with pytest.raises(FileNotFoundError):
        migration.migrate_database(path)
    assert not path.exists()


def test_existing_fk_violation_refused(legacy):
    with closing(sqlite3.connect(legacy)) as connection:
        connection.execute("UPDATE asset SET owner_id=99")
        connection.commit()
    with pytest.raises(ValueError, match="foreign-key"):
        migration.migrate_database(legacy)


def test_orm_created_schema_is_compatible(tmp_path):
    path = tmp_path / "orm.db"
    result = subprocess.run([sys.executable, "-c", "from app import app,db\nwith app.app_context(): db.create_all()"],
        env=dict(os.environ, SQLALCHEMY_DATABASE_URI="sqlite:///" + path.as_posix(), JWT_SECRET_KEY=secrets.token_urlsafe(32)),
        capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stderr
    assert migration.migrate_database(path) == ([], None)
