"""Local-only backup/DDL/refusal checks on tmp_path SQLite files."""
from contextlib import closing
import hashlib
import os
import secrets
import sqlite3
import subprocess
import sys

import pytest
from migrations import notification_management_migration as migration


@pytest.fixture
def legacy(tmp_path):
    path = tmp_path / "existing.db"
    with closing(sqlite3.connect(path)) as connection:
        connection.executescript("""
            CREATE TABLE user(id INTEGER PRIMARY KEY,username TEXT,password_hash TEXT);
            INSERT INTO user VALUES(1,'Original','preserved-hash');
            CREATE TABLE asset(id INTEGER PRIMARY KEY,name TEXT,owner_id INTEGER REFERENCES user(id));
            INSERT INTO asset VALUES(1,'Original asset',1);
            CREATE TABLE audit_log(id INTEGER PRIMARY KEY,description TEXT);
            INSERT INTO audit_log VALUES(1,'Original audit evidence');
            CREATE TABLE asset_history(id INTEGER PRIMARY KEY,changes TEXT);
            INSERT INTO asset_history VALUES(1,'Original history');
            CREATE TABLE vulnerability(id INTEGER PRIMARY KEY,title TEXT);
            INSERT INTO vulnerability VALUES(1,'Original finding');
        """)
    return path


def snapshot(path):
    with closing(sqlite3.connect(path)) as connection:
        return {name: connection.execute(f"SELECT * FROM {name} ORDER BY id").fetchall()
                for name in ("user", "asset", "audit_log", "asset_history", "vulnerability")}


def test_backup_constraints_recipient_relationship_and_idempotency(legacy):
    before = snapshot(legacy)
    changes, backup = migration.migrate_database(legacy)
    assert len(changes) == 2 and backup.is_file()
    assert snapshot(legacy) == snapshot(backup) == before
    with closing(sqlite3.connect(legacy)) as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        assert {r[1] for r in connection.execute("PRAGMA table_info(notification)")} == migration.COLUMNS
        connection.execute("INSERT INTO notification VALUES(1,1,'Test','Test','System Notification','Low','Unread','2026-01-01',NULL)")
        connection.commit()
        for sql in ("UPDATE notification SET severity='Urgent'", "UPDATE notification SET status='Read'", "UPDATE notification SET notification_type='Fake'",
                    "UPDATE notification SET read_at='2026-01-02'", "UPDATE notification SET status='Read',read_at='2025-01-01'", "UPDATE notification SET user_id=99999", "DELETE FROM user WHERE id=1"):
            with pytest.raises(sqlite3.IntegrityError): connection.execute(sql)
            connection.rollback()
        assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert not connection.execute("PRAGMA foreign_key_check").fetchall()
    assert migration.migrate_database(legacy) == ([], None)
    assert len(list((legacy.parent / "backups").glob("*.db"))) == 1


def test_dryrun_is_readonly(legacy):
    digest = hashlib.sha256(legacy.read_bytes()).digest()
    assert len(migration.migrate_database(legacy, dry_run=True)[0]) == 2
    assert hashlib.sha256(legacy.read_bytes()).digest() == digest and not (legacy.parent / "backups").exists()


@pytest.mark.parametrize("ddl", ["CREATE TABLE notification(id INTEGER PRIMARY KEY,teammate_data TEXT)",
    migration.CREATE_TABLE.replace("ON DELETE RESTRICT", "ON DELETE CASCADE"),
    migration.CREATE_TABLE.replace("title VARCHAR(200) NOT NULL", "title VARCHAR(200)"),
    migration.CREATE_TABLE.replace("'Unread','Read'", "'Unread','Read','Archived'"),
    migration.CREATE_TABLE.replace("read_at >= created_at", "1=1"),
    "CREATE VIEW notification AS SELECT id FROM user"])
def test_refuse_incompatible_objects_without_overwrite(legacy, ddl):
    with closing(sqlite3.connect(legacy)) as connection:
        connection.execute(ddl); connection.commit()
    digest = hashlib.sha256(legacy.read_bytes()).digest()
    with pytest.raises(ValueError, match="incompatible"): migration.migrate_database(legacy)
    assert hashlib.sha256(legacy.read_bytes()).digest() == digest


def test_incompatible_index_refused(legacy):
    migration.migrate_database(legacy)
    with closing(sqlite3.connect(legacy)) as connection:
        connection.execute("DROP INDEX ix_notification_user_id")
        connection.execute("CREATE INDEX ix_notification_user_id ON notification(severity)"); connection.commit()
    with pytest.raises(ValueError, match="index"): migration.migrate_database(legacy)


def test_failed_ddl_rolls_back_and_retains_backup(legacy, monkeypatch):
    original = migration.schema_changes
    monkeypatch.setattr(migration, "schema_changes", lambda conn: original(conn) + ["CREATE INDEX forced ON absent(id)"])
    with pytest.raises(sqlite3.OperationalError): migration.migrate_database(legacy)
    with closing(sqlite3.connect(legacy)) as connection:
        assert connection.execute("SELECT name FROM sqlite_master WHERE name='notification'").fetchone() is None
    assert len(list((legacy.parent / "backups").glob("*.db"))) == 1


def test_fk_violation_refused(legacy):
    with closing(sqlite3.connect(legacy)) as connection:
        connection.execute("UPDATE asset SET owner_id=99999"); connection.commit()
    digest = hashlib.sha256(legacy.read_bytes()).digest()
    with pytest.raises(ValueError, match="foreign-key"): migration.migrate_database(legacy)
    assert hashlib.sha256(legacy.read_bytes()).digest() == digest


def test_missing_database_not_created(tmp_path):
    path = tmp_path / "missing.db"
    with pytest.raises(FileNotFoundError): migration.migrate_database(path)
    assert not path.exists()


def test_missing_prerequisites_refused(tmp_path):
    path = tmp_path / "unrelated.db"
    with closing(sqlite3.connect(path)) as connection: connection.execute("CREATE TABLE unrelated(id INTEGER)")
    with pytest.raises(ValueError, match="User and AuditLog"): migration.migrate_database(path)


def test_orm_compatible(tmp_path):
    path = tmp_path / "orm.db"
    result = subprocess.run([sys.executable, "-c", "from app import app,db\nwith app.app_context(): db.create_all()"],
        env=dict(os.environ, SQLALCHEMY_DATABASE_URI="sqlite:///" + path.as_posix(), JWT_SECRET_KEY=secrets.token_urlsafe(32)),
        capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stderr
    assert migration.migrate_database(path) == ([], None)
