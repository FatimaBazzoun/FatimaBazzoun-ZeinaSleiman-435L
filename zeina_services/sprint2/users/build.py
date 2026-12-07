"""
PyBuilder configuration - Service 1: Users and Identity Management.
Author: Zeina Sleiman

Run from this directory:   pyb build | pyb test | pyb coverage | pyb package | pyb clean
The Makefile next to this file calls the same tasks.
"""
import py_compile
import subprocess
import sys
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from pybuilder.core import Author, depends, description, init, task, use_plugin

use_plugin("core")

SERVICE = "users"
name = "sirms-users-service"
version = "2.0.0"
summary = "SIRMS Sprint II - Service 1: Users and Identity Management"
authors = [Author("Zeina Sleiman", "")]
license = "Academic use - EECE 435L"
default_task = "package"

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]                      # zeina_services/
TARGET = HERE / "target"
TEST_FILE = f"tests/test_{SERVICE}.py"
SOURCES = sorted([ROOT / "config.py", ROOT / "run.py", ROOT / "app" / "services" / f"{SERVICE}.py",
                  *(ROOT / "app").glob("*.py"), *(ROOT / "app" / "models").glob("*.py"),
                  ROOT / "app" / "services" / "__init__.py"])
EXTRA_FILES = [ROOT / "requirements.txt", ROOT / ".env.example", HERE / "Dockerfile"]


@init
def configure(project):
    """Project metadata and dependencies, read from the pinned requirements files."""
    for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").split():
        library, release = line.split("==")
        project.depends_on(library, "==" + release)
    for line in (ROOT / "requirements-dev.txt").read_text(encoding="utf-8").split():
        if "==" in line:
            library, release = line.split("==")
            project.build_depends_on(library, "==" + release)


def _pytest(*options):
    subprocess.run([sys.executable, "-m", "pytest", TEST_FILE, *options], cwd=ROOT, check=True)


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
@description("Run the pytest suite of the service against temporary databases")
def test(logger):
    (TARGET / "reports").mkdir(parents=True, exist_ok=True)
    _pytest("-ra", f"--junitxml={TARGET / 'reports' / 'junit.xml'}")
    logger.info("Test report written to target/reports/junit.xml")


@task
@description("Run the tests with coverage.py (terminal and HTML reports)")
def coverage(logger):
    _pytest("-q", "--cov=app", "--cov=config", "--cov-report=term-missing",
            f"--cov-report=html:{TARGET / 'htmlcov'}", f"--cov-config={ROOT / '.coveragerc'}")
    logger.info("HTML coverage report written to target/htmlcov/index.html")


@task
@depends("build", "test")
@description("Create the distributable zip of the service after build and test pass")
def package(logger):
    archive = TARGET / f"{name}-{version}.zip"
    with ZipFile(archive, "w", ZIP_DEFLATED) as bundle:
        for source in [*SOURCES, *EXTRA_FILES]:
            member = source.name if source.parent == HERE else source.relative_to(ROOT).as_posix()
            bundle.write(source, member)
            logger.info("Packaged %s", member)
    logger.info("Created %s (%d bytes)", archive.relative_to(HERE).as_posix(), archive.stat().st_size)
