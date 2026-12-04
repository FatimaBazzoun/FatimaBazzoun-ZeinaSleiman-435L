"""Profile the authenticated Users list on disposable SQLite data."""

import argparse
import cProfile
from datetime import datetime, timezone
import inspect
import os
from pathlib import Path
import pstats
import secrets
import statistics
import sys
import time
import tracemalloc

from flask_jwt_extended import create_access_token
from line_profiler import LineProfiler
from memory_profiler import LineProfiler as MemoryLineProfiler, show_results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="Directory containing app.py")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)

    sys.path.insert(0, str(args.source.resolve()))
    os.environ["PYTHON_DOTENV_DISABLED"] = "1"
    os.environ["JWT_SECRET_KEY"] = secrets.token_hex(32)
    os.environ["SQLALCHEMY_DATABASE_URI"] = "sqlite://"
    from app import User, app, db, get_users, serialize_user

    created = datetime(2026, 1, 1, tzinfo=timezone.utc)
    records = 1500
    requests_per_run = 15
    with app.app_context():
        assert db.engine.url.database in (None, "", ":memory:")
        db.create_all()
        db.session.execute(db.insert(User), [
            {"full_name": f"Fixture User {number}", "username": f"fixture_{number}",
             "email": f"fixture_{number}@example.test", "department": "Test",
             "password_hash": "fixture-" + "x" * 150, "account_status": "Active",
             "role": "Security Administrator" if number == 1 else "Regular Employee/User",
             "created_at": created, "last_login_at": None}
            for number in range(1, records + 1)
        ])
        db.session.commit()
        token = create_access_token(identity="1")

    client = app.test_client()

    def list_users():
        response = client.get("/Fatima-Bazzoun-Zeina/users", headers={"Authorization": f"Bearer {token}"})
        if response.status_code != 200:
            raise RuntimeError(f"GET /users returned {response.status_code}")
        return response

    response = list_users()
    rows = response.get_json()["users"]
    assert len(rows) == records and rows[0]["id"] == 1 and rows[-1]["id"] == records
    assert "password_hash" not in rows[0]
    del rows, response

    def workload():
        for _ in range(requests_per_run):
            list_users()

    elapsed = []
    for _ in range(5):
        start = time.perf_counter()
        workload()
        elapsed.append((time.perf_counter() - start) * 1000 / requests_per_run)

    tracemalloc.start()
    workload()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    cpu = cProfile.Profile()
    cpu.runcall(workload)
    cpu.dump_stats(str(args.output / "cpu.prof"))
    with (args.output / "cpu.txt").open("w", encoding="utf-8") as output:
        pstats.Stats(cpu, stream=output).strip_dirs().sort_stats("cumulative").print_stats(22)

    handler = inspect.unwrap(get_users)
    lines = LineProfiler(handler, serialize_user)
    lines.runcall(workload)
    with (args.output / "lines.txt").open("w", encoding="utf-8") as output:
        lines.print_stats(stream=output, output_unit=0.001)

    memory = MemoryLineProfiler()
    memory.add_function(handler)
    memory.enable_by_count()
    try:
        list_users()
    finally:
        memory.disable_by_count()
    with (args.output / "memory.txt").open("w", encoding="utf-8") as output:
        show_results(memory, stream=output)

    summary = (
        f"Workload: GET /users with {records} users, 5 runs of {requests_per_run} requests\n"
        f"Python: {sys.version.split()[0]} on {sys.platform}\n"
        f"Median across runs: {statistics.median(elapsed):.2f} ms per request\n"
        f"Individual runs: {', '.join(f'{value:.2f}' for value in elapsed)} ms per request\n"
        f"Peak Python allocations: {peak / 1024 / 1024:.2f} MiB\n"
    )
    (args.output / "summary.txt").write_text(summary, encoding="utf-8")
    print(summary, end="")
    print(f"CPU, line and memory reports: {args.output.resolve()}")


if __name__ == "__main__":
    main()
