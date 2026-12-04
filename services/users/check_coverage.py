"""Run pytest-cov and show coverage of the Users route handlers separately."""

import ast
import json
import os
from pathlib import Path
import subprocess
import sys

from build import TEST_FILES


def main():
    service = Path(__file__).resolve().parent
    root = service.parents[1]
    output = service / "target" / "coverage"
    output.mkdir(parents=True, exist_ok=True)
    report = output / "coverage.json"
    environment = {**os.environ, "COVERAGE_FILE": str(output / ".coverage")}
    subprocess.run([sys.executable, "-m", "pytest", "-q", "--cov=app", "--cov=services.users.serve",
                    "--cov=services.users.rate_limit", "--cov-report=term", f"--cov-report=json:{report}",
                    *TEST_FILES], cwd=root, env=environment, check=True)
    files = json.loads(report.read_text(encoding="utf-8"))["files"]
    app_coverage = next(data for path, data in files.items() if Path(path).name == "app.py")
    handlers = ast.parse((root / "app.py").read_text(encoding="utf-8")).body
    route_lines = set()
    for handler in handlers:
        if not isinstance(handler, ast.FunctionDef):
            continue
        routes = [decorator.args[0].value for decorator in handler.decorator_list
                  if isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)
                  and decorator.func.attr == "route" and decorator.args
                  and isinstance(decorator.args[0], ast.Constant) and isinstance(decorator.args[0].value, str)]
        if any(route.split("/")[2] in ("users", "roles") for route in routes if route.count("/") >= 2):
            route_lines.update(range(handler.lineno + 1, handler.end_lineno + 1))

    executed = route_lines.intersection(app_coverage["executed_lines"])
    missing = route_lines.intersection(app_coverage["missing_lines"])
    total = len(executed) + len(missing)
    print(f"\nUsers and Roles route bodies: {len(executed)}/{total} executable lines ({len(executed) / total:.1%})")
    print("The app.py row above also includes the other services in the shared Flask code.")


if __name__ == "__main__":
    main()
