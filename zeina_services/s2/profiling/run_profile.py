"""
Profile one service:  python -m zeina_services.s2.profiling.run_profile <reports|vulnerabilities|playbooks> <before|after>
Author: Zeina Sleiman

Run from the repository root. Tools: cProfile (CPU), line_profiler (lines), memory_profiler (memory).
"before" turns the optimization of the service off, "after" turns it on. The code of the
routes is the same in the two runs. Reports go to zeina_services/evidence/s2/profiling/<service>/.

Each run makes a new SQLite file in a temporary folder with a fixed amount of generated
data. The demonstration database is never opened.
"""
import cProfile
import inspect
import io
import json
import os
import platform
import pstats
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PREFIX = "/Fatima-Bazzoun-Zeina"
SERVICES = ("reports", "vulnerabilities", "playbooks")
SWITCH = {"reports": "S2_REPORT_PARALLEL", "vulnerabilities": "S2_VULNERABILITY_INDEXES", "playbooks": "S2_PLAYBOOK_EAGER"}
DESCRIPTION = {
    "reports": "10 x GET /reports/summary; sources in a second process with 300 assets, 600 incidents, 400 threats, 1,000 log rows",
    "vulnerabilities": "300 x GET /vulnerabilities/search?severity=..&status=.. with 60,000 rows (97% Closed)",
    "playbooks": "20 x GET /playbooks with 300 playbooks and 1,200 response actions",
}
OPTIMIZATION = {
    "reports": "one shared URL opener and the five sources read at the same time (before: new opener for each call, one source after the other)",
    "vulnerabilities": "indexes (severity, status) and (status) on the vulnerability table (before: no such index)",
    "playbooks": "the actions of all playbooks are read with one query (before: one query for each playbook)",
}
SEVERITIES = ("Low", "Medium", "High", "Critical")
SEARCHES = (("Critical", "Open"), ("High", "In Progress"), ("Critical", "Under Investigation"))


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def fill(sprint1, service):
    """Generated rows, added with bulk inserts. Returns nothing; the amounts are fixed."""
    db = sprint1.db
    now = datetime.now(timezone.utc)
    hash_ = "pbkdf2:sha256:1000$profile$" + "0" * 64          # these accounts never log in
    db.session.execute(sprint1.User.__table__.insert(), [
        {"full_name": name, "username": name, "email": f"{name}@sirms.example", "password_hash": hash_,
         "department": "Security", "role": role, "account_status": "Active", "created_at": now}
        for name, role in (("admin1", "Security Administrator"), ("analyst1", "Security Analyst"))])
    assets = 300 if service == "reports" else 50
    db.session.execute(sprint1.Asset.__table__.insert(), [
        {"name": f"asset-{n:04d}", "asset_type": ("Server", "Workstation", "Database")[n % 3],
         "ip_address": f"10.1.{n // 250}.{n % 250 + 1}", "department": "Security", "owner": "admin1", "owner_id": 1,
         "criticality": SEVERITIES[n % 4], "status": "Active"} for n in range(assets)])
    if service == "reports":
        db.session.execute(sprint1.Incident.__table__.insert(), [
            {"title": f"Incident {n}", "description": "Generated incident", "category": "Malware",
             "severity": SEVERITIES[n % 4], "reporter_id": 1, "asset_id": n % assets + 1, "status": "Open",
             "created_at": now - timedelta(hours=n)} for n in range(600)])
        db.session.execute(sprint1.Threat.__table__.insert(), [
            {"threat_type": "Domain", "threat_value": f"bad-{n}.example", "description": "Generated indicator",
             "severity": SEVERITIES[n % 4], "source": "Feed", "date_added": now - timedelta(minutes=n)}
            for n in range(400)])
        db.session.execute(sprint1.AuditLog.__table__.insert(), [
            {"user_id": 1, "action": ("LOGIN_SUCCESS", "ASSET_UPDATED", "LOGIN_FAILURE")[n % 3],
             "description": "Generated activity", "timestamp": now - timedelta(minutes=n),
             "severity": "Information", "related_service": "Users and Identity Management"} for n in range(1000)])
    if service == "vulnerabilities":
        rows = []
        for n in range(60000):
            status = ("Open", "Under Investigation", "In Progress", "Resolved")[n % 4] if n % 100 < 3 else "Closed"
            created = now - timedelta(days=n % 700 + 2)
            rows.append({"title": f"Vulnerability {n}", "description": "Generated vulnerability",
                         "cve_identifier": f"CVE-2025-{100000 + n}", "cvss_score": (n % 100) / 10,
                         "severity": SEVERITIES[(n // 7) % 4], "asset_id": n % assets + 1, "discovery_source": "Scanner",
                         "status": status, "created_at": created,
                         "resolved_at": created + timedelta(days=1) if status in ("Resolved", "Closed") else None})
        db.session.execute(sprint1.Vulnerability.__table__.insert(), rows)
    if service == "playbooks":
        db.session.execute(sprint1.Playbook.__table__.insert(), [
            {"name": f"Playbook {n}", "description": "Generated playbook", "incident_category": "Malware",
             "severity": SEVERITIES[n % 4], "created_by": 1, "created_at": now} for n in range(300)])
        db.session.execute(sprint1.ResponseAction.__table__.insert(), [
            {"playbook_id": n // 4 + 1, "action_description": f"Step {n % 4 + 1}", "step_number": n % 4 + 1,
             "status": "Pending", "created_at": now} for n in range(1200)])
    db.session.commit()


def workload(service, client, headers, requests=None):
    if service == "reports":
        for _ in range(requests or 10):
            assert client.get(PREFIX + "/reports/summary", headers=headers).status_code == 200
    elif service == "vulnerabilities":
        for number in range(requests or 300):
            severity, status = SEARCHES[number % 3]
            response = client.get(f"{PREFIX}/vulnerabilities/search?severity={severity}&status={status}", headers=headers)
            assert response.status_code == 200
    else:
        for _ in range(requests or 20):
            assert client.get(PREFIX + "/playbooks", headers=headers).status_code == 200


def main(service, label):
    folder = tempfile.mkdtemp(prefix=f"s2_profile_{service}_")
    port = free_port()
    os.environ.update({
        "PYTHON_DOTENV_DISABLED": "1", "S2_ENV": "development", "S2_SERVICE": "sources",
        "JWT_SECRET_KEY": "profiling-only-key-" + "0" * 32,
        "SQLALCHEMY_DATABASE_URI": "sqlite:///" + (Path(folder) / "profile.db").as_posix(),
        "REPORT_SOURCE_BASE_URL": f"http://127.0.0.1:{port}{PREFIX}",
        "S2_PORT": str(port), SWITCH[service]: "1" if label == "after" else "0",
    })
    sys.path.insert(0, str(ROOT))
    import line_profiler
    from line_profiler import LineProfiler
    from memory_profiler import LineProfiler as MemoryLineProfiler, memory_usage, show_results
    from sqlalchemy import event

    import app as sprint1
    import security_reports
    from zeina_services.s2 import service as layer
    from zeina_services.s2.settings import load_settings

    settings = load_settings()
    layer.configure(sprint1, settings)
    layer.prepare_database(sprint1, settings)
    sprint1.app.config["TESTING"] = True
    with sprint1.app.app_context():
        fill(sprint1, service)
        headers = {"Authorization": "Bearer " + sprint1.create_access_token(identity="1")}
        engine = sprint1.db.engine
    client = sprint1.app.test_client()

    sources = None
    if service == "reports":           # the source APIs run in a second process, as in the containers
        sources = subprocess.Popen([sys.executable, "-m", "zeina_services.s2.serve"], cwd=ROOT,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                break
            except OSError:
                time.sleep(0.2)

    view = {"reports": "security_summary_report", "vulnerabilities": "search_vulnerabilities",
            "playbooks": "get_playbooks"}[service]
    view_function = inspect.unwrap(sprint1.app.view_functions[view])
    extra = {"reports": [sprint1.generate_security_report, security_reports.SecurityReportsService.generate,
                         security_reports.ReportAPIClient.fetch, layer.PrefetchedClient.fetch],
             "vulnerabilities": [sprint1.serialize_vulnerability],
             "playbooks": [sprint1.serialize_playbook]}[service]
    url = {"reports": "/reports/summary", "vulnerabilities": "/vulnerabilities/search?severity=Critical&status=Open",
           "playbooks": "/playbooks"}[service]

    out_dir = ROOT / "zeina_services" / "evidence" / "s2" / "profiling" / service
    out_dir.mkdir(parents=True, exist_ok=True)
    header = (f"Service: {service} | Run: {label} | Student: Zeina Sleiman\n"
              f"Workload: {DESCRIPTION[service]}\n"
              f"Optimization ({'on' if label == 'after' else 'off'}): {OPTIMIZATION[service]}\n"
              f"Environment: Python {platform.python_version()}, {platform.system()} {platform.release()}, "
              f"{platform.machine()}, SQLite file database, Flask test client\n")

    def write(name, text):
        (out_dir / f"{label}_{name}.txt").write_text(header + "\n" + text, encoding="utf-8")
        print(f"--- {label}_{name}.txt ---\n{header}\n{text}")

    try:
        workload(service, client, headers, requests=3)           # warm-up

        # 1. Wall time and SQL statement count of this process, with no profiler attached
        statements = [0]
        event.listen(engine, "before_cursor_execute", lambda *a: statements.__setitem__(0, statements[0] + 1))
        times = []
        for _ in range(5):
            statements[0] = 0
            started = time.perf_counter()
            workload(service, client, headers)
            times.append(time.perf_counter() - started)
        sql_count = statements[0]

        # 2. cProfile
        profiler = cProfile.Profile()
        profiler.enable()
        workload(service, client, headers)
        profiler.disable()
        stream = io.StringIO()
        stats = pstats.Stats(profiler, stream=stream).strip_dirs().sort_stats("tottime")
        stats.print_stats(15)
        cpu_total = stats.total_tt
        write("cprofile", f"Tool: cProfile, sorted by total time, top 15 functions\n\n{stream.getvalue()}")

        # 3. line_profiler on the route function and the functions it calls
        lines = LineProfiler(view_function, *extra)
        lines.enable_by_count()
        workload(service, client, headers)
        lines.disable_by_count()
        stream = io.StringIO()
        lines.print_stats(stream=stream, output_unit=1e-3, stripzeros=True)
        write("line_profiler", f"Tool: line_profiler {line_profiler.__version__}, time unit 1 ms\n\n{stream.getvalue()}")

        # 4. memory_profiler: peak memory of the workload, then line by line for one request
        baseline = memory_usage(-1, interval=0.05, timeout=0.3, max_usage=True)
        peak = memory_usage((workload, (service, client, headers)), interval=0.01, max_usage=True)
        memory_lines = MemoryLineProfiler()
        wrapped = memory_lines(view_function)
        with sprint1.app.test_request_context(PREFIX + url, headers=headers):
            wrapped()
        stream = io.StringIO()
        show_results(memory_lines, stream=stream, precision=3)
        write("memory_profiler",
              f"Tool: memory_profiler\nProcess memory before workload: {baseline:.2f} MiB\n"
              f"Peak process memory during workload: {peak:.2f} MiB\n"
              f"Increase: {peak - baseline:.2f} MiB\n\nLine-by-line memory of one request ({url}):\n{stream.getvalue()}")
    finally:
        if sources is not None:
            sources.terminate()

    summary = {"service": service, "label": label, "workload": DESCRIPTION[service],
               "optimization": OPTIMIZATION[service],
               "wall_seconds_median_of_5": round(statistics.median(times), 4),
               "wall_seconds_runs": [round(t, 4) for t in times],
               "cprofile_total_seconds": round(cpu_total, 4), "sql_statements": sql_count,
               "memory_baseline_mib": round(baseline, 2), "memory_peak_mib": round(peak, 2)}
    (out_dir / f"{label}_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in SERVICES or sys.argv[2] not in ("before", "after"):
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
