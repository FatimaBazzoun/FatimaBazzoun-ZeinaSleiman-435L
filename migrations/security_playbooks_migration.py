"""Backup-first additive Playbook/Action/retained execution-history schema."""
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
    "playbook": """CREATE TABLE playbook (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name VARCHAR(200) NOT NULL,
        description TEXT NOT NULL,
        incident_category VARCHAR(100) NOT NULL,
        severity VARCHAR(20) NOT NULL,
        created_by INTEGER NOT NULL REFERENCES user(id) ON DELETE RESTRICT,
        created_at DATETIME NOT NULL,
        CONSTRAINT ck_playbook_severity CHECK(severity IN ('Low','Medium','High','Critical'))
    )""",
    "response_action": """CREATE TABLE response_action (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        playbook_id INTEGER NOT NULL REFERENCES playbook(id) ON DELETE RESTRICT,
        action_description TEXT NOT NULL,
        step_number INTEGER NOT NULL,
        status VARCHAR(20) NOT NULL,
        assigned_user_id INTEGER REFERENCES user(id) ON DELETE RESTRICT,
        created_at DATETIME NOT NULL,
        completed_at DATETIME,
        CONSTRAINT uq_response_action_step UNIQUE(playbook_id,step_number),
        CONSTRAINT ck_response_action_step CHECK(step_number > 0),
        CONSTRAINT ck_response_action_status CHECK(status IN ('Pending','In Progress','Completed')),
        CONSTRAINT ck_response_action_assignee CHECK(status = 'Pending' OR assigned_user_id IS NOT NULL),
        CONSTRAINT ck_response_action_completion CHECK((status = 'Completed') = (completed_at IS NOT NULL)),
        CONSTRAINT ck_response_action_dates CHECK(completed_at IS NULL OR completed_at >= created_at)
    )""",
    "action_execution_history": """CREATE TABLE action_execution_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        action_id INTEGER NOT NULL,
        playbook_id INTEGER NOT NULL,
        event VARCHAR(20) NOT NULL,
        user_id INTEGER NOT NULL REFERENCES user(id) ON DELETE RESTRICT,
        timestamp DATETIME NOT NULL,
        changes TEXT NOT NULL,
        CONSTRAINT ck_action_history_event CHECK(event IN ('CREATED','UPDATED','DELETED'))
    )""",
}
COLUMNS = {"playbook": {"id", "name", "description", "incident_category", "severity", "created_by", "created_at"},
           "response_action": {"id", "playbook_id", "action_description", "step_number", "status", "assigned_user_id", "created_at", "completed_at"},
           "action_execution_history": {"id", "action_id", "playbook_id", "event", "user_id", "timestamp", "changes"}}
OPTIONAL = {"playbook": {"id"}, "response_action": {"id", "assigned_user_id", "completed_at"}, "action_execution_history": {"id"}}
REFERENCES = {"playbook": {("created_by", "user", "id", "RESTRICT")},
              "response_action": {("playbook_id", "playbook", "id", "RESTRICT"), ("assigned_user_id", "user", "id", "RESTRICT")},
              "action_execution_history": {("user_id", "user", "id", "RESTRICT")}}
CHECKS = {"playbook": ("severityin('low','medium','high','critical')",),
          "response_action": ("step_number>0", "statusin('pending','inprogress','completed')",
              "status='pending'orassigned_user_idisnotnull", "(status='completed')=(completed_atisnotnull)",
              "completed_atisnullorcompleted_at>=created_at"),
          "action_execution_history": ("eventin('created','updated','deleted')",)}
INDEXES = {"ix_playbook_created_by": ("playbook", "created_by"),
           "ix_response_action_playbook_id": ("response_action", "playbook_id"),
           "ix_response_action_assigned_user_id": ("response_action", "assigned_user_id"),
           "ix_action_execution_history_action_id": ("action_execution_history", "action_id"),
           "ix_action_execution_history_playbook_id": ("action_execution_history", "playbook_id"),
           "ix_action_execution_history_user_id": ("action_execution_history", "user_id")}
TRIGGERS = {"action_history_no_" + op.lower(): f"CREATE TRIGGER action_history_no_{op.lower()} BEFORE {op} ON action_execution_history "
            "BEGIN SELECT RAISE(ABORT, 'Action execution history is immutable'); END" for op in ("UPDATE", "DELETE")}


def compact(value):
    return "".join(value.lower().split())


def schema_changes(connection):
    objects = {r[0]: (r[1], r[2], r[3]) for r in connection.execute("SELECT name,type,sql,tbl_name FROM sqlite_master")}
    if not all(name in objects and objects[name][0] == "table" for name in ("user", "audit_log", "notification")):
        raise ValueError("Existing User, AuditLog and Notification tables required")
    if connection.execute("PRAGMA foreign_key_check").fetchall():
        raise ValueError("Existing foreign-key violations require manual review")
    changes = []
    for table, ddl in TABLES.items():
        if table not in objects:
            changes.append(ddl)
            continue
        if objects[table][0] != "table":
            raise ValueError(f"Existing {table} object is incompatible")
        columns = connection.execute(f"PRAGMA table_info({table})").fetchall()
        sql = compact(objects[table][1])
        refs = {(r[3], r[2], r[4], r[6]) for r in connection.execute(f"PRAGMA foreign_key_list({table})")}
        if (not COLUMNS[table].issubset({r[1] for r in columns})
            or any(r[1] in COLUMNS[table] - OPTIONAL[table] and not r[3] for r in columns)
            or not any(r[1] == "id" and r[2].upper() == "INTEGER" and r[5] == 1 for r in columns)
            or "autoincrement" not in sql or refs != REFERENCES[table]
            or any("check(" + check + ")" not in sql for check in CHECKS[table])):
            raise ValueError(f"Existing {table} schema is incompatible; refusing to overwrite it")
        if table == "response_action":
            unique_steps = any(r[2] and [i[2] for i in connection.execute('PRAGMA index_info("' + r[1].replace('"', '""') + '")')] == ["playbook_id", "step_number"]
                               for r in connection.execute("PRAGMA index_list(response_action)"))
            if not unique_steps:
                raise ValueError("Existing response_action unique-step constraint is incompatible")
    for name, (table, field) in INDEXES.items():
        if name not in objects:
            changes.append(f"CREATE INDEX {name} ON {table}({field})")
        elif (objects[name][0] != "index" or objects[name][2] != table
              or [r[2] for r in connection.execute(f"PRAGMA index_info({name})")] != [field]):
            raise ValueError(f"Existing index {name} is incompatible")
    for name, ddl in TRIGGERS.items():
        if name not in objects:
            changes.append(ddl)
        elif objects[name][0] != "trigger" or compact(objects[name][1]) != compact(ddl):
            raise ValueError(f"Existing history trigger {name} is incompatible")
    return changes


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
        backup = directory / f"{database.stem}-security-playbooks-{stamp}.db"
        with closing(sqlite3.connect(backup)) as destination:
            source.backup(destination)
    with closing(sqlite3.connect(database.as_uri() + "?mode=rw", uri=True)) as target:
        try:
            target.execute("PRAGMA foreign_keys=ON")
            target.execute("BEGIN IMMEDIATE")
            for ddl in schema_changes(target):
                target.execute(ddl)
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
    for ddl in changes: print(ddl)


if __name__ == "__main__": main()
