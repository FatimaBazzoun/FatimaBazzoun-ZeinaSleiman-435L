"""
Shared pytest fixtures for services 6, 7 and 9.
Author: Zeina Sleiman

The Sprint I application is one module-level object, so it is imported once with a
temporary SQLite file. Each test gets empty tables and new seed data.
"""
import os
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_DIRECTORY = tempfile.mkdtemp(prefix="s2-tests-")
os.environ["PYTHON_DOTENV_DISABLED"] = "1"
os.environ["JWT_SECRET_KEY"] = "pytest-only-key-0123456789-abcdefghij"
os.environ["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + (Path(_DIRECTORY) / "tests.db").as_posix()
os.environ["REPORT_SOURCE_BASE_URL"] = "http://sources.test/Fatima-Bazzoun-Zeina"
os.environ["S2_SERVICE"] = "sources"
os.environ["S2_FAULT_INJECTION"] = "1"

import app as sprint1  # noqa: E402
from zeina_services.s2 import indexing, seed as seed_module  # noqa: E402
from zeina_services.s2.service import configure  # noqa: E402
from zeina_services.s2.settings import load_settings  # noqa: E402

PREFIX = "/Fatima-Bazzoun-Zeina"
REAL_FETCH = sprint1.ReportAPIClient.fetch
PASSWORD = "Passw0rd!"
# A cheap hash keeps the suite fast; the application checks it with the same function.
PASSWORD_HASH = sprint1.generate_password_hash(PASSWORD, method="pbkdf2:sha256:1000")
SETTINGS = load_settings()
configure(sprint1, SETTINGS)
sprint1.app.config["TESTING"] = True
sprint1.app.config["PROPAGATE_EXCEPTIONS"] = False


def fetch_in_process(self, source):
    """Stand-in for the HTTP call of ReportAPIClient: ask the same application in process."""
    from security_reports import ReportSourceError
    url = self.sources.get(source)
    if not url:
        raise ReportSourceError(source, "Required report source is not configured or implemented")
    path = url.split("sources.test", 1)[1]
    response = sprint1.app.test_client().get(path, headers={"Authorization": self.authorization})
    if response.status_code != 200:
        status = 503 if response.status_code >= 500 or response.status_code == 404 else 502
        raise ReportSourceError(source, "Required report source did not return a successful response", status)
    payload = response.get_json()
    if source == "users":
        payload = payload.get("users") if isinstance(payload, dict) else None
    if not isinstance(payload, list):
        raise ReportSourceError(source, "Report source returned an incompatible record list", 502)
    return payload


@pytest.fixture()
def api(monkeypatch):
    sprint1.app.config["S2_SETTINGS"] = dict(SETTINGS)
    with sprint1.app.app_context():
        sprint1.db.session.remove()
        sprint1.db.drop_all()
        with sprint1.db.engine.begin() as connection:
            for name in ("audit_log_immutable", "action_history_no_update", "action_history_no_delete"):
                connection.exec_driver_sql(f"DROP TRIGGER IF EXISTS {name}")
        sprint1.db.create_all()
        indexing.create_vulnerability_indexes(sprint1.db.engine)
        seed_module.seed(sprint1, password_hash=PASSWORD_HASH)
        sprint1.db.session.remove()
    monkeypatch.setattr(sprint1.ReportAPIClient, "fetch", fetch_in_process)
    return sprint1.app.test_client()


@pytest.fixture()
def tokens(api):
    result = {}
    for username in ("admin1", "analyst1", "auditor1", "employee1"):
        response = api.post(PREFIX + "/users/login", json={"username": username, "password": PASSWORD})
        assert response.status_code == 200, response.get_json()
        result[username.rstrip("1")] = {"Authorization": "Bearer " + response.get_json()["access_token"]}
    return result


@pytest.fixture()
def only_service():
    """Limit the process to one service, as each container does."""
    def choose(name):
        sprint1.app.config["S2_SETTINGS"] = {**SETTINGS, "SERVICE": name}
    return choose


@pytest.fixture()
def count_queries():
    """Count the SQL statements that run inside a with-block."""
    from contextlib import contextmanager
    from sqlalchemy import event

    @contextmanager
    def counter():
        statements = []

        def record(_conn, _cursor, statement, _params, _context, _many):
            statements.append(statement)
        with sprint1.app.app_context():
            engine = sprint1.db.engine
        event.listen(engine, "before_cursor_execute", record)
        try:
            yield statements
        finally:
            event.remove(engine, "before_cursor_execute", record)
    return counter
