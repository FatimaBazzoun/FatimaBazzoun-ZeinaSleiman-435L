"""
Query plan for the username lookup, with and without the Sprint II index.
    python -m profiling.query_plan
Author: Zeina Sleiman
Uses the real table definition from the User model in a temporary database.
"""
import os
import sqlite3
import tempfile

from app import create_app

QUERY = "EXPLAIN QUERY PLAN SELECT * FROM users WHERE lower(users.username) = ?"


def plan(path):
    con = sqlite3.connect(path)
    try:
        return [row[3] for row in con.execute(QUERY, ("admin",))]
    finally:
        con.close()


def main():
    path = os.path.join(tempfile.mkdtemp(prefix="sirms_plan_"), "plan.db").replace("\\", "/")
    create_app({"ENV_NAME": "testing", "TESTING": True, "SQLALCHEMY_DATABASE_URI": "sqlite:///" + path})
    print("Query: SELECT * FROM users WHERE lower(users.username) = ?")
    print("After  (ix_users_username_lower present):", plan(path))
    con = sqlite3.connect(path)
    con.execute("DROP INDEX ix_users_username_lower")
    con.commit()
    con.close()
    print("Before (ix_users_username_lower removed):", plan(path))


if __name__ == "__main__":
    main()
