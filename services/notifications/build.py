"""Build, test and package the standalone Notification and Alert Management service."""

from pathlib import Path
import py_compile
import subprocess
import sys
from zipfile import ZIP_DEFLATED, ZipFile

from pybuilder.core import depends, init, task, use_plugin


use_plugin("core")

name = "notification-management"
version = "2.0.0"
summary = "Sprint II Notification and Alert Management service"
default_task = "package_notifications"

SERVICE = Path(__file__).resolve().parent
ROOT = SERVICE.parents[1]
RUNTIME_FILES = (
    ROOT / "app.py", ROOT / "security_reports.py",
    SERVICE / "serve.py", SERVICE / "requirements.txt",
)
TEST_FILES = (
    "tests/test_notification_management.py",
    "tests/test_notification_migration.py", "tests/test_notifications_sprint2.py",
)


@init
def configure(project):
    for requirement in (SERVICE / "requirements.txt").read_text(encoding="utf-8").splitlines():
        library, release = requirement.split("==")
        project.depends_on(library, f"=={release}")


@task
def build_notifications():
    output = SERVICE / "target" / "compiled"
    output.mkdir(parents=True, exist_ok=True)
    for source in RUNTIME_FILES:
        if source.suffix == ".py":
            py_compile.compile(str(source), cfile=str(output / (source.stem + ".pyc")), doraise=True)
            print(f"Compiled {source.relative_to(ROOT)}")


@task
def test_notifications():
    subprocess.run([sys.executable, "-m", "pytest", "-q", "-r", "a", *TEST_FILES], cwd=ROOT, check=True)


@task
@depends("build_notifications")
def package_notifications():
    archive = SERVICE / "target" / f"{name}-{version}.zip"
    with ZipFile(archive, "w", ZIP_DEFLATED) as package:
        for source in RUNTIME_FILES:
            member = source.relative_to(ROOT).as_posix()
            package.write(source, member)
            print(f"Packaged {member}")
    print(f"Created {archive}")
