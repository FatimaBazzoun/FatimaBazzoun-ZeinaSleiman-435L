"""
Before/after table:  python -m profiling.compare <users|assets|incidents>
Author: Zeina Sleiman
Reads the summary files written by profiling.run_profile. It only reports
the measured numbers; it does not decide that a change is an improvement.
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROWS = (("Wall time, median of 5 runs (s)", "wall_seconds_median_of_5"),
        ("cProfile total time (s)", "cprofile_total_seconds"),
        ("SQL statements per workload", "sql_statements"),
        ("Peak process memory (MiB)", "memory_peak_mib"))


def main(service):
    folder = os.path.join(ROOT, "evidence", "profiling", service)
    before, after = (json.load(open(os.path.join(folder, f"{label}_summary.json"), encoding="utf-8"))
                     for label in ("before", "after"))
    lines = [f"Service: {service} | Student: Zeina Sleiman", f"Workload: {before['workload']}", "",
             f"{'Measurement':<34}{'Before':>12}{'After':>12}{'Change':>12}"]
    for title, key in ROWS:
        old, new = before[key], after[key]
        change = f"{(new - old) / old * 100:+.1f}%" if old else "n/a"
        lines.append(f"{title:<34}{old:>12}{new:>12}{change:>12}")
    text = "\n".join(lines)
    with open(os.path.join(folder, "comparison.txt"), "w", encoding="utf-8") as handle:
        handle.write(text + "\n")
    print(text)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
