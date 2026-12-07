"""
Database Indexing for service 7 (Vulnerability Management).
Author: Zeina Sleiman

The Sprint I table has indexes on cve_identifier and asset_id only. The search API
also filters on severity and status, and the reports count rows by these columns.
These indexes are added when the service starts. They change no data and no response.
"""
from sqlalchemy import text

VULNERABILITY_INDEXES = {
    "ix_vulnerability_severity_status": "CREATE INDEX IF NOT EXISTS ix_vulnerability_severity_status "
                                        "ON vulnerability (severity, status)",
    "ix_vulnerability_status": "CREATE INDEX IF NOT EXISTS ix_vulnerability_status ON vulnerability (status)",
}


def create_vulnerability_indexes(engine):
    with engine.begin() as connection:
        for statement in VULNERABILITY_INDEXES.values():
            connection.execute(text(statement))


def drop_vulnerability_indexes(engine):
    with engine.begin() as connection:
        for name in VULNERABILITY_INDEXES:
            connection.execute(text(f"DROP INDEX IF EXISTS {name}"))


def index_names(engine, table="vulnerability"):
    with engine.connect() as connection:
        rows = connection.execute(text("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = :t "
                                       "ORDER BY name"), {"t": table})
        return [row[0] for row in rows]


def query_plan(engine, sql, parameters=None):
    """Return the EXPLAIN QUERY PLAN detail lines for one statement."""
    with engine.connect() as connection:
        rows = connection.execute(text("EXPLAIN QUERY PLAN " + sql), parameters or {})
        return [row[-1] for row in rows]
