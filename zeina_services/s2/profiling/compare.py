"""
Before/after table:  python -m zeina_services.s2.profiling.compare <reports|vulnerabilities|playbooks>
Author: Zeina Sleiman
Reads the summary files written by run_profile. It only reports the measured numbers;
it does not decide that a change is an improvement.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
ROWS = (("Wall time, median of 5 runs (s)", "wall_seconds_median_of_5"),
        ("cProfile total time (s)", "cprofile_total_seconds"),
        ("SQL statements per workload", "sql_statements"),
        ("Peak process memory (MiB)", "memory_peak_mib"))


def main(service):
    folder = ROOT / "zeina_services" / "evidence" / "s2" / "profiling" / service
    before, after = (json.loads((folder / f"{label}_summary.json").read_text(encoding="utf-8"))
                     for label in ("before", "after"))
    lines = [f"Service: {service} | Student: Zeina Sleiman", f"Workload: {before['workload']}",
             f"Optimization: {before['optimization']}", "",
             f"{'Measurement':<34}{'Before':>12}{'After':>12}{'Change':>12}"]
    for title, key in ROWS:
        old, new = before[key], after[key]
        change = f"{(new - old) / old * 100:+.1f}%" if old else "n/a"
        lines.append(f"{title:<34}{old:>12}{new:>12}{change:>12}")
    text = "\n".join(lines)
    (folder / "comparison.txt").write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
