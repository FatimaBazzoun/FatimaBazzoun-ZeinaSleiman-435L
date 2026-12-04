"""Compare the same authenticated notification search workload at Sprint I and Sprint II."""

import argparse
import cProfile
from datetime import datetime, timedelta
import inspect
import os
from pathlib import Path
import pstats
import secrets
from statistics import median
import subprocess
import sys
from time import perf_counter
import tracemalloc

from flask_jwt_extended import create_access_token
from line_profiler import LineProfiler
from memory_profiler import LineProfiler as MemoryLineProfiler, show_results


SERVICE = Path(__file__).resolve().parent
ROOT = SERVICE.parents[1]
TARGET = SERVICE / "target"
PROFILE = TARGET / "profile"
BASELINE = "1878019"
NOTIFICATION_COUNT = 2500
REQUESTS = 15
ROUNDS = 5
NOTIFICATIONS = "/Fatima-Bazzoun-Zeina/notifications/search?status=Unread"


def seed_notifications():
    os.environ.update(PYTHON_DOTENV_DISABLED="1", SQLALCHEMY_DATABASE_URI="sqlite://",
                      JWT_SECRET_KEY=secrets.token_hex(32))
    from app import Notification, ROLE_AUDITOR, User, app, db

    with app.app_context():
        assert str(db.engine.url) == "sqlite://"
        db.create_all()
        auditor = User(full_name="Profile Auditor", username="profile_auditor",
                       email="auditor@notification-profile.example.test", password_hash="fixture-token-only",
                       department="Security Lab", role=ROLE_AUDITOR, account_status="Active")
        db.session.add(auditor)
        db.session.flush()
        start = datetime(2026, 1, 1)
        db.session.execute(db.insert(Notification), [
            {"user_id": auditor.id, "title": f"Synthetic alert {index}", "message": "Notification profiling fixture",
             "notification_type": "System Notification", "severity": "Low", "status": "Unread",
             "created_at": start + timedelta(seconds=index // 2), "read_at": None}
            for index in range(NOTIFICATION_COUNT)
        ])
        db.session.commit()
        token = create_access_token(identity=str(auditor.id))
    return {"Authorization": f"Bearer {token}"}



def compare():
    baseline = TARGET / "sprint1"
    baseline.mkdir(parents=True, exist_ok=True)
    for filename in ("app.py", "security_reports.py"):
        (baseline / filename).write_bytes(subprocess.check_output(["git", "show", f"{BASELINE}:{filename}"], cwd=ROOT))
    for phase in ("before", "after"):
        print(f"\n{phase.capitalize()} ({BASELINE if phase == 'before' else 'Sprint II, column query'})", flush=True)
        subprocess.run([sys.executable, "-m", "services.notifications.compare_profiles", "--phase", phase], cwd=ROOT, check=True)
    assert (PROFILE / "before/notifications.json").read_bytes() == (PROFILE / "after/notifications.json").read_bytes()
    print("The authenticated notification response matched byte for byte.")


def profile(phase):
    current = phase == "after"
    if not current:
        sys.path.insert(0, str(TARGET / "sprint1"))
    headers = seed_notifications()
    from app import app, search_notifications

    handler = inspect.unwrap(search_notifications)
    client = app.test_client()
    initial = client.get(NOTIFICATIONS, headers=headers)
    assert initial.status_code == 200 and len(initial.get_json()) == NOTIFICATION_COUNT
    output = PROFILE / phase
    output.mkdir(parents=True, exist_ok=True)
    (output / "notifications.json").write_bytes(initial.data)
    del initial

    def workload():
        for _ in range(REQUESTS):
            response = client.get(NOTIFICATIONS, headers=headers)
            assert response.status_code == 200

    times = []
    for _ in range(ROUNDS):
        start = perf_counter()
        workload()
        times.append((perf_counter() - start) * 1000 / REQUESTS)

    tracemalloc.start()
    workload()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    cpu = cProfile.Profile()
    cpu.runcall(workload)
    cpu.dump_stats(str(output / "cpu.prof"))
    with (output / "cpu.txt").open("w", encoding="utf-8") as report:
        stats = pstats.Stats(cpu, stream=report).strip_dirs().sort_stats("cumulative")
        stats.print_stats(15)
        stats.print_stats(r"search_notifications|serialize_notification|_instance\(")

    lines = LineProfiler(handler)
    lines.runcall(workload)
    with (output / "lines.txt").open("w", encoding="utf-8") as report:
        lines.print_stats(stream=report, output_unit=0.001)

    memory = MemoryLineProfiler()
    memory.add_function(handler)
    memory.enable_by_count()
    try:
        assert client.get(NOTIFICATIONS, headers=headers).status_code == 200
    finally:
        memory.disable_by_count()
    with (output / "memory.txt").open("w", encoding="utf-8") as report:
        show_results(memory, stream=report)

    summary = (f"GET /notifications/search?status=Unread with {NOTIFICATION_COUNT} records, {ROUNDS} rounds of {REQUESTS} requests\n"
               f"Python {sys.version.split()[0]} on {sys.platform}\n"
               f"Median across rounds: {median(times):.2f} ms per request\n"
               f"Peak Python allocations during requests: {peak / 1024 / 1024:.2f} MiB\n")
    (output / "summary.txt").write_text(summary, encoding="utf-8")
    print(summary, end="")


def show(tool):
    for phase in ("before", "after"):
        path = PROFILE / phase / f"{tool}.txt"
        lines = path.read_text(encoding="utf-8").splitlines()
        print(f"\n{phase.capitalize()} - {path.name}")
        if tool == "cpu":
            selected = (line for line in lines if any(name in line for name in (
                "function calls", "ncalls", "(workload)", "(search_notifications)", "(serialize_notification)", "(_instance)")))
            print("\n".join(dict.fromkeys(selected)))
        else:
            for line in lines:
                if line.strip() and (not line.lstrip().split()[0].isdigit() or any(part in line for part in (
                        "actor = db.session", "statement = db.select", "statement = notification_summary_query",
                        "statement.where(getattr", "serialize_notification(row)", "def search_notifications"))):
                    print(line)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--phase", choices=("before", "after"))
    mode.add_argument("--show", choices=("cpu", "lines", "memory"))
    options = parser.parse_args()
    if options.phase:
        profile(options.phase)
    elif options.show:
        show(options.show)
    else:
        compare()
