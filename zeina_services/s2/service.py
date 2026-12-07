"""
Sprint II service layer for services 6 (Security Reports), 7 (Vulnerability Management)
and 9 (Security Playbooks and Response Automation).
Author: Zeina Sleiman

The Sprint I routes stay in app.py and are not edited. configure() adds, at start-up:
  - one service for each process (the other routes answer 404),
  - JSON answers for 404, 405, 500 and 503,
  - the analytics route of service 6,
  - the three optimizations (parallel report sources, vulnerability indexes,
    one query for the actions of all playbooks).
"""
import sqlite3
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

from flask import g, jsonify, request
from sqlalchemy import event
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import selectinload

from zeina_services.s2 import analytics, indexing

PREFIX = "/Fatima-Bazzoun-Zeina"
SERVICE_ENDPOINTS = {
    "reports": frozenset({"security_summary_report", "incident_report", "asset_report", "threat_report",
                          "vulnerability_report", "activity_report", "security_analytics_report"}),
    "vulnerabilities": frozenset({"create_vulnerability", "get_vulnerabilities", "search_vulnerabilities",
                                  "get_vulnerability", "update_vulnerability", "delete_vulnerability"}),
    "playbooks": frozenset({"create_playbook", "get_playbooks", "get_playbook", "add_response_action",
                            "update_response_action", "delete_playbook"}),
    "sources": None,   # every Sprint I route: login and the report source APIs
}
SUMMARY_SOURCES = ("users", "assets", "incidents", "threats", "activity")


class PrefetchedClient:
    """Read several report sources at the same time; give results in the order asked."""

    def __init__(self, client, sources):
        self._client = client
        self._pool = ThreadPoolExecutor(max_workers=len(sources))
        self._pending = {name: self._pool.submit(client.fetch, name) for name in sources}
        self._pool.shutdown(wait=False)

    def fetch(self, source):
        pending = self._pending.pop(source, None)
        if pending is None:
            return self._client.fetch(source)
        return pending.result()   # raises the same ReportSourceError as a direct call


def reuse_report_opener(reports_module):
    """Build the URL opener one time. The Sprint I client builds a new one for each source call,
    and each new opener loads the certificate store again. The handlers are the same."""
    opener = reports_module.build_opener(reports_module.NoReportRedirects())
    reports_module.build_opener = lambda *_handlers: opener
    return opener


def parallel_reports_service(base):
    class ParallelReportsService(base):
        def generate(self, kind):
            if kind == "summary":
                self.client = PrefetchedClient(self.client, SUMMARY_SOURCES)
            return super().generate(kind)
    return ParallelReportsService


def enable_eager_playbook_actions(sprint1):
    """Load the actions of all selected playbooks with one query, not one query each."""
    def add_loader(state):
        mapper = state.bind_mapper
        if (state.is_select and not state.is_column_load and not state.is_relationship_load
                and mapper is not None and mapper.class_ is sprint1.Playbook):
            state.statement = state.statement.options(selectinload(sprint1.Playbook.actions))
    event.listen(sprint1.db.session, "do_orm_execute", add_loader)
    return add_loader


def disable_eager_playbook_actions(sprint1, listener):
    event.remove(sprint1.db.session, "do_orm_execute", listener)


def add_analytics_route(sprint1):
    app = sprint1.app

    @app.route(PREFIX + "/reports/analytics", methods=["GET"])
    @sprint1.require_user_roles(sprint1.ROLE_SECURITY_ADMINISTRATOR, sprint1.ROLE_AUDITOR)
    def security_analytics_report():
        if set(request.args) - {"days", "top"} or request.get_data():
            return jsonify({"error": "Only the query parameters days and top are accepted"}), 400
        try:
            days = analytics.bounded_int(request.args, "days", 1, 365, None)
            top = analytics.bounded_int(request.args, "top", 1, 20, 5)
        except analytics.AnalyticsParameterError as error:
            return jsonify({"error": str(error)}), 400
        try:
            client = sprint1.ReportAPIClient(app.config["REPORT_SERVICE_URLS"], request.headers["Authorization"])
            reports = sprint1.SecurityReportsService(PrefetchedClient(client, analytics.SOURCES))
            return jsonify(analytics.build_analytics(reports, days, top)), 200
        except sprint1.ReportSourceError as error:
            return jsonify({"error": str(error), "source": error.source}), error.status


def configure(sprint1, settings):
    """Attach the Sprint II behaviour to the Sprint I application object."""
    app = sprint1.app
    service = settings["SERVICE"]
    app.config["S2_SETTINGS"] = settings

    if service in ("reports", "sources"):
        add_analytics_route(sprint1)
        if settings["PARALLEL_REPORT_SOURCES"]:
            import security_reports
            reuse_report_opener(security_reports)
            sprint1.SecurityReportsService = parallel_reports_service(sprint1.SecurityReportsService)
    if settings["EAGER_PLAYBOOK_ACTIONS"] and service in ("playbooks", "sources"):
        app.config["S2_EAGER_LISTENER"] = enable_eager_playbook_actions(sprint1)

    @app.before_request
    def s2_before_request():
        g.s2_started = time.perf_counter()
        current = app.config["S2_SETTINGS"]
        allowed = SERVICE_ENDPOINTS[current["SERVICE"]]
        if allowed is not None and request.endpoint is not None and request.endpoint not in allowed:
            return jsonify({"error": "Resource not found"}), 404
        # Demo-only fault injection, off unless S2_FAULT_INJECTION=1.
        if current["FAULT_INJECTION"]:
            fault = request.headers.get("X-Simulate-Fault", "").lower()
            if fault == "internal":
                raise RuntimeError("Simulated unexpected failure with internal detail: db_password=hunter2")
            if fault == "unavailable":
                raise OperationalError("SELECT 1", {}, sqlite3.OperationalError("unable to open database file"))
        return None

    @app.after_request
    def s2_log_request(response):
        started = g.pop("s2_started", None)
        if started is not None and not app.config.get("TESTING"):
            app.logger.info("%s %s -> %s (%.1f ms)", request.method, request.path,
                            response.status_code, (time.perf_counter() - started) * 1000)
        return response

    @app.errorhandler(404)
    def s2_not_found(_error):
        return jsonify({"error": "Resource not found"}), 404

    @app.errorhandler(405)
    def s2_method_not_allowed(_error):
        return jsonify({"error": "Method not allowed for this resource"}), 405

    @app.errorhandler(OperationalError)
    def s2_database_unavailable(_error):
        sprint1.db.session.rollback()
        app.logger.error("Database unavailable for %s %s", request.method, request.path)
        response = jsonify({"error": "Service temporarily unavailable; the database cannot be reached"})
        response.status_code = 503
        response.headers["Retry-After"] = "30"
        return response

    @app.errorhandler(500)
    def s2_internal_error(_error):
        reference = uuid.uuid4().hex[:12]
        app.logger.error("Unexpected error, reference %s (details are in the traceback above)", reference)
        return jsonify({"error": "Internal server error", "reference": reference}), 500

    return app


def prepare_database(sprint1, settings):
    with sprint1.app.app_context():
        sprint1.db.create_all()
        if settings["VULNERABILITY_INDEXES"]:
            indexing.create_vulnerability_indexes(sprint1.db.engine)
