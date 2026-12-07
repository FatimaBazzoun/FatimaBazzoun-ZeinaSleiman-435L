"""
Print the coverage that belongs to one service.
Author: Zeina Sleiman

app.py holds the routes of all nine services, so its file total is not useful for one
service. This script reads the coverage.py JSON report and counts only the lines of
the route functions of the chosen service, plus the Sprint II modules.
Usage (from the repository root):  python -m zeina_services.s2.route_coverage <service> <coverage.json>
"""
import ast
import json
import sys
from pathlib import Path

from zeina_services.s2.service import SERVICE_ENDPOINTS

ROOT = Path(__file__).resolve().parents[2]
HELPERS = {
    "reports": {"generate_security_report"},
    "vulnerabilities": {"serialize_vulnerability", "normalize_cve", "vulnerability_input", "find_vulnerability"},
    "playbooks": {"serialize_response_action", "serialize_playbook", "execution_history_unavailable",
                  "lock", "snapshot", "record"},
}
MODULES = {
    "reports": ("security_reports.py", "analytics.py", "service.py", "settings.py"),
    "vulnerabilities": ("indexing.py", "service.py", "settings.py"),
    "playbooks": ("service.py", "settings.py"),
}


def function_lines(names):
    tree = ast.parse((ROOT / "app.py").read_text(encoding="utf-8"))
    lines = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name in names:
            lines.update(range(node.lineno + 1, node.end_lineno + 1))
    return lines


def main():
    service, report = sys.argv[1], Path(sys.argv[2])
    files = json.loads(report.read_text(encoding="utf-8"))["files"]
    by_name = {Path(path).name: data for path, data in files.items()}
    print(f"\nCoverage for the {service} service (branch coverage on)")
    print(f"{'Part':<58}{'Stmts':>7}{'Miss':>6}{'Cover':>8}")
    print("-" * 79)
    wanted = function_lines((SERVICE_ENDPOINTS[service] - {"security_analytics_report"}) | HELPERS[service])
    app_data = by_name["app.py"]
    executed = wanted & set(app_data["executed_lines"])
    missing = wanted & set(app_data["missing_lines"])
    total = len(executed) + len(missing)
    print(f"{'app.py - route functions of this service only':<58}{total:>7}{len(missing):>6}{len(executed) / total:>8.1%}")
    all_statements, all_missing = total, len(missing)
    for name in MODULES[service]:
        summary = by_name[name]["summary"]
        label = name if name == "security_reports.py" else "zeina_services/s2/" + name
        print(f"{label:<58}{summary['num_statements']:>7}{summary['missing_lines']:>6}{summary['percent_covered'] / 100:>8.1%}")
        all_statements += summary["num_statements"]
        all_missing += summary["missing_lines"]
    print("-" * 79)
    print(f"{'TOTAL (statements)':<58}{all_statements:>7}{all_missing:>6}{(all_statements - all_missing) / all_statements:>8.1%}")
    if missing:
        print("Lines of the route functions not run by the tests (app.py): " + ", ".join(map(str, sorted(missing))))
    whole = app_data["summary"]
    print(f"Note: the whole app.py file ({whole['num_statements']} statements, all nine services) shows "
          f"{whole['percent_covered']:.0f}% in this run,\nbecause the routes of the other services are outside this test suite.")


if __name__ == "__main__":
    main()
