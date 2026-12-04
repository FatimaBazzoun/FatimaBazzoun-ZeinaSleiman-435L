"""Report executable coverage for the Notification route bodies and probes."""

import ast
import json
import os
from pathlib import Path
import subprocess
import sys

from services.notifications.build import TEST_FILES
from services.notifications.serve import NOTIFICATION_ENDPOINTS


def main():
    service = Path(__file__).resolve().parent
    root = service.parents[1]
    output = service / "target" / "coverage"
    output.mkdir(parents=True, exist_ok=True)
    report = output / "coverage.json"
    subprocess.run([sys.executable, "-m", "pytest", "-q", "--cov=app", "--cov=services.notifications.serve",
                    "--cov-report=term", f"--cov-report=json:{report}",
                    *TEST_FILES], cwd=root, env={**os.environ, "COVERAGE_FILE": str(output / ".coverage")}, check=True)
    files = json.loads(report.read_text(encoding="utf-8"))["files"]
    app_coverage = next(data for path, data in files.items() if Path(path).name == "app.py")
    handlers = ast.parse((root / "app.py").read_text(encoding="utf-8")).body
    route_lines = {line for handler in handlers if isinstance(handler, ast.FunctionDef)
                   and handler.name in NOTIFICATION_ENDPOINTS | {'notification_summary_query'}
                   for line in range(handler.lineno + 1, handler.end_lineno + 1)}
    executed = route_lines.intersection(app_coverage["executed_lines"])
    total = len(executed) + len(route_lines.intersection(app_coverage["missing_lines"]))
    print(f"\nNotification route bodies: {len(executed)}/{total} executable lines ({len(executed) / total:.1%})")
    print("The app.py row includes the other services in the shared Flask code.")


if __name__ == "__main__":
    main()
