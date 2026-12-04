"""Compare the same authenticated inventory workload at Sprint I and Sprint II."""

import argparse
import cProfile
import inspect
from pathlib import Path
import pstats
from statistics import median
import subprocess
import sys
from time import perf_counter
import tracemalloc

from line_profiler import LineProfiler
from memory_profiler import LineProfiler as MemoryLineProfiler, show_results

from services.assets.benchmark_cache import ASSET_COUNT, ASSET_LIST, REQUESTS, ROUNDS, isolated_database, seed_inventory
from services.assets.cache import AssetListCache
from services.assets.serve import configure_assets_service


SERVICE = Path(__file__).resolve().parent
ROOT = SERVICE.parents[1]
TARGET = SERVICE / "target"
PROFILE = TARGET / "profile"
BASELINE = "1878019"


def compare():
    baseline = TARGET / "sprint1"
    baseline.mkdir(parents=True, exist_ok=True)
    for filename in ("app.py", "security_reports.py"):
        (baseline / filename).write_bytes(subprocess.check_output(["git", "show", f"{BASELINE}:{filename}"], cwd=ROOT))
    for phase in ("before", "after"):
        print(f"\n{phase.capitalize()} ({BASELINE if phase == 'before' else 'Sprint II, warm cache'})", flush=True)
        subprocess.run([sys.executable, "-m", "services.assets.compare_profiles", "--phase", phase], cwd=ROOT, check=True)
    assert (PROFILE / "before/inventory.json").read_bytes() == (PROFILE / "after/inventory.json").read_bytes()
    print("The authenticated inventory response matched byte for byte.")


def profile(phase):
    current = phase == "after"
    if not current:
        sys.path.insert(0, str(TARGET / "sprint1"))
    isolated_database()
    headers = seed_inventory()
    from app import app, get_assets

    handler = inspect.unwrap(get_assets)
    if current:
        configure_assets_service(app, AssetListCache(300))
    client = app.test_client()
    initial = client.get(ASSET_LIST, headers=headers)
    assert initial.status_code == 200 and len(initial.get_json()) == ASSET_COUNT
    if current:
        assert initial.headers["X-Asset-Cache"] == "MISS"
    output = PROFILE / phase
    output.mkdir(parents=True, exist_ok=True)
    (output / "inventory.json").write_bytes(initial.data)
    del initial

    def workload():
        for _ in range(REQUESTS):
            response = client.get(ASSET_LIST, headers=headers)
            assert response.status_code == 200
            if current:
                assert response.headers["X-Asset-Cache"] == "HIT"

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
        stats.print_stats("get_assets|asset_list_response|serialize_asset|cache.py")

    lines = LineProfiler(handler)
    lines.runcall(workload)
    with (output / "lines.txt").open("w", encoding="utf-8") as report:
        lines.print_stats(stream=report, output_unit=0.001)

    memory = MemoryLineProfiler()
    memory.add_function(handler)
    memory.enable_by_count()
    try:
        assert client.get(ASSET_LIST, headers=headers).status_code == 200
    finally:
        memory.disable_by_count()
    with (output / "memory.txt").open("w", encoding="utf-8") as report:
        show_results(memory, stream=report)

    summary = (f"GET /assets with {ASSET_COUNT} assets, {ROUNDS} rounds of {REQUESTS} requests\n"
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
                "function calls", "ncalls", "(workload)", "(get_assets)", "(serialize_asset)", "cache.py")))
            print("\n".join(dict.fromkeys(selected)))
        else:
            for line in lines:
                if line.strip() and (not line.lstrip().split()[0].isdigit() or any(
                        part in line for part in ("db.session", "return ", "cache.get", "response_class", "assets]", "get_assets"))):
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
