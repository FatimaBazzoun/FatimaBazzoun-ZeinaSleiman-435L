"""Compare the Users workload at the Sprint I baseline and current revision."""

import argparse
from pathlib import Path
import subprocess
import sys


SERVICE = Path(__file__).resolve().parent
ROOT = SERVICE.parents[1]
OUTPUT = SERVICE / "target" / "profile"
BASELINE_COMMIT = "1878019"


def compare():
    baseline = SERVICE / "target" / "sprint1"
    baseline.mkdir(parents=True, exist_ok=True)
    for filename in ("app.py", "security_reports.py"):
        (baseline / filename).write_bytes(subprocess.check_output(
            ["git", "show", f"{BASELINE_COMMIT}:{filename}"], cwd=ROOT))
    for stage, source in (("before", baseline), ("after", ROOT)):
        print(f"\n{stage.title()} optimization ({BASELINE_COMMIT if stage == 'before' else 'current code'})", flush=True)
        subprocess.run([sys.executable, str(SERVICE / "profile_users.py"),
                        "--source", str(source), "--output", str(OUTPUT / stage)], check=True)


def show(tool):
    for stage in ("before", "after"):
        path = OUTPUT / stage / f"{tool}.txt"
        lines = path.read_text(encoding="utf-8").splitlines()
        print(f"\n{stage.title()} - {path.name}")
        if tool == "cpu":
            for line in lines[:7] + [line for line in lines[7:17] if line.strip()][:6]:
                print(line)
        else:
            for line in lines[:18]:
                print(line)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--show", choices=("cpu", "lines", "memory"))
    args = parser.parse_args()
    if args.show:
        show(args.show)
    else:
        compare()
