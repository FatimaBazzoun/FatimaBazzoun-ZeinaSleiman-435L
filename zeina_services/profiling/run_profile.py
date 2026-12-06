"""
Profile one service:  python -m profiling.run_profile <users|assets|incidents> <before|after>
Author: Zeina Sleiman

Tools: cProfile (CPU), line_profiler (lines), memory_profiler (memory).
Reports are written to evidence/profiling/<service>/<label>_*.txt.
"""
import cProfile
import io
import json
import os
import platform
import pstats
import statistics
import sys
import time

from flask import g
import line_profiler
from line_profiler import LineProfiler
from memory_profiler import LineProfiler as MemoryLineProfiler, memory_usage, show_results
from sqlalchemy import event

from app.extensions import db
from app.models import Asset, Incident, User
from app.services import assets, incidents, users
from profiling import workload

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGETS = {   # view function (without the role decorator), extra functions, URL, view kwargs
    "users": (users.get_user_by_username.__wrapped__, [User.to_dict], "/users/USER00042", {"username": "USER00042"}),
    "assets": (assets.get_all_assets.__wrapped__, [Asset.to_dict], "/assets", {}),
    "incidents": (incidents.get_all_incidents.__wrapped__, [Incident.to_dict], "/incidents", {}),
}


def main(service, label):
    out_dir = os.path.join(ROOT, "evidence", "profiling", service)
    os.makedirs(out_dir, exist_ok=True)
    app, headers, names = workload.build(service)
    view, extra, url, kwargs = TARGETS[service]
    header = (f"Service: {service} | Run: {label} | Student: Zeina Sleiman\n"
              f"Workload: {workload.DESCRIPTION[service]} (seed {workload.SEED})\n"
              f"Environment: Python {platform.python_version()}, {platform.system()} {platform.release()}, "
              f"{platform.machine()}, SQLite file database, Flask test client\n")

    def write(name, text):
        with open(os.path.join(out_dir, f"{label}_{name}.txt"), "w", encoding="utf-8") as handle:
            handle.write(header + "\n" + text)
        print(f"--- {label}_{name}.txt ---\n{header}\n{text}")

    workload.run(service, app, headers, names, requests=3)           # warm-up

    # 1. Wall time and SQL statement count, with no profiler attached
    statements = [0]
    with app.app_context():
        event.listen(db.engine, "before_cursor_execute", lambda *a: statements.__setitem__(0, statements[0] + 1))
    times = []
    for _ in range(5):
        statements[0] = 0
        started = time.perf_counter()
        workload.run(service, app, headers, names)
        times.append(time.perf_counter() - started)
    sql_count = statements[0]

    # 2. cProfile
    profiler = cProfile.Profile()
    profiler.enable()
    workload.run(service, app, headers, names)
    profiler.disable()
    stream = io.StringIO()
    stats = pstats.Stats(profiler, stream=stream).strip_dirs().sort_stats("tottime")
    stats.print_stats(15)
    cpu_total = stats.total_tt
    write("cprofile", f"Tool: cProfile, sorted by total time, top 15 functions\n\n{stream.getvalue()}")

    # 3. line_profiler on the route function and its serializer
    lines = LineProfiler(view, *extra)
    lines.enable_by_count()
    workload.run(service, app, headers, names)
    lines.disable_by_count()
    stream = io.StringIO()
    lines.print_stats(stream=stream, output_unit=1e-3, stripzeros=True)
    write("line_profiler", f"Tool: line_profiler {line_profiler.__version__}, time unit 1 ms\n\n{stream.getvalue()}")

    # 4. memory_profiler: peak memory of the workload, then line by line for one request
    baseline = memory_usage(-1, interval=0.05, timeout=0.3, max_usage=True)
    peak = memory_usage((workload.run, (service, app, headers, names)), interval=0.01, max_usage=True)
    memory_lines = MemoryLineProfiler()
    wrapped = memory_lines(view)
    with app.test_request_context(url):
        g.user = db.session.get(User, 1)
        wrapped(**kwargs)
    stream = io.StringIO()
    show_results(memory_lines, stream=stream, precision=3)
    write("memory_profiler",
          f"Tool: memory_profiler\nProcess memory before workload: {baseline:.2f} MiB\n"
          f"Peak process memory during workload: {peak:.2f} MiB\n"
          f"Increase: {peak - baseline:.2f} MiB\n\nLine-by-line memory of one request ({url}):\n{stream.getvalue()}")

    summary = {"service": service, "label": label, "workload": workload.DESCRIPTION[service],
               "wall_seconds_median_of_5": round(statistics.median(times), 4),
               "wall_seconds_runs": [round(t, 4) for t in times],
               "cprofile_total_seconds": round(cpu_total, 4), "sql_statements": sql_count,
               "memory_baseline_mib": round(baseline, 2), "memory_peak_mib": round(peak, 2)}
    with open(os.path.join(out_dir, f"{label}_summary.json"), "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in TARGETS or sys.argv[2] not in ("before", "after"):
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
