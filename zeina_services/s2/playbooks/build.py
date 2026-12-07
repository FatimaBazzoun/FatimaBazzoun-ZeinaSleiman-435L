"""
PyBuilder configuration - Service 9: Security Playbooks and Response Automation.
Author: Zeina Sleiman

Run from this directory:   pyb build | pyb test | pyb coverage | pyb package | pyb clean
The Makefile next to this file calls the same tasks.
The Sprint I routes of this service are in app.py (repository root) and are not changed.
"""
import py_compile
import subprocess
import sys
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from pybuilder.core import Author, depends, description, init, task, use_plugin

use_plugin("core")

SERVICE = "playbooks"
name = "sirms-playbooks-service"
version = "2.0.0"
summary = "SIRMS Sprint II - Service 9: Security Playbooks and Response Automation"
authors = [Author("Zeina Sleiman", "")]
license = "Academic use - EECE 435L"
default_task = "package"

HERE = Path(__file__).resolve().parent
S2 = HERE.parent                            # zeina_services/s2/
ROOT = S2.parents[1]                        # repository root (app.py)
TARGET = HERE / "target"
TEST_FILES = [f"tests/test_{SERVICE}.py", "tests/test_configuration.py"]
SOURCES = [ROOT / "app.py", ROOT / "security_reports.py", *sorted(S2.glob("*.py"))]
EXTRA_FILES = [S2 / "requirements.txt", S2 / ".env.example", S2 / "docker-compose.yml", HERE / "Dockerfile"]


@init
def configure(project):
    """Project metadata and dependencies, read from the pinned requirements files."""
    for line in (S2 / "requirements.txt").read_text(encoding="utf-8").split():
        library, release = line.split("==")
        project.depends_on(library, "==" + release)
    for line in (S2 / "requirements-dev.txt").read_text(encoding="utf-8").split():
        if "==" in line:
            library, release = line.split("==")
            project.build_depends_on(library, "==" + release)


def _pytest(*options):
    subprocess.run([sys.executable, "-m", "pytest", *TEST_FILES, *options], cwd=S2, check=True)


@task
@description("Compile every source file of the service to find syntax errors")
def build(logger):
    compiled = TARGET / "compiled"
    compiled.mkdir(parents=True, exist_ok=True)
    for source in SOURCES:
        relative = source.relative_to(ROOT)
        py_compile.compile(str(source), cfile=str(compiled / (relative.as_posix().replace("/", ".") + "c")), doraise=True)
        logger.info("Compiled %s", relative.as_posix())
    logger.info("Build OK: %d files compiled for the %s service", len(SOURCES), SERVICE)


@task
@description("Run the pytest suite of the service against a temporary database")
def test(logger):
    (TARGET / "reports").mkdir(parents=True, exist_ok=True)
    _pytest("-ra", f"--junitxml={TARGET / 'reports' / 'junit.xml'}")
    logger.info("Test report written to target/reports/junit.xml")


@task
@description("Run the tests with coverage.py and print the coverage of this service")
def coverage(logger):
    report = TARGET / "coverage.json"
    TARGET.mkdir(parents=True, exist_ok=True)
    _pytest("-q", "--cov=app", "--cov=security_reports", "--cov=zeina_services.s2", "--cov-report=",
            f"--cov-report=json:{report}", f"--cov-report=html:{TARGET / 'htmlcov'}",
            f"--cov-config={S2 / '.coveragerc'}")
    subprocess.run([sys.executable, "-m", "zeina_services.s2.route_coverage", SERVICE, str(report)], cwd=ROOT, check=True)
    logger.info("HTML coverage report written to target/htmlcov/index.html")


@task
@depends("build", "test")
@description("Create the distributable zip of the service after build and test pass")
def package(logger):
    archive = TARGET / f"{name}-{version}.zip"
    with ZipFile(archive, "w", ZIP_DEFLATED) as bundle:
        for source in [*SOURCES, *EXTRA_FILES]:
            member = source.relative_to(ROOT).as_posix()
            bundle.write(source, member)
            logger.info("Packaged %s", member)
    logger.info("Created %s (%d bytes)", archive.relative_to(HERE).as_posix(), archive.stat().st_size)
