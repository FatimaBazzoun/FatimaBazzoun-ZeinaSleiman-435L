from flask import Flask

from services.threats.serve import configure_threat_service
from test_threat_intelligence import api, send  # noqa: F401


def test_threat_list_and_search_match_the_single_record_contract(api):
    assert send(api, "create").status_code == 201
    detail = send(api, "one", "auditor").json
    entries = send(api, "list", "auditor").json
    assert len(entries) == 2 and entries[0] == detail
    assert [entry["id"] for entry in entries] == sorted(entry["id"] for entry in entries)
    assert send(api, "search", "analyst").json == [detail]


def test_dedicated_service_filters_routes_and_returns_generic_errors():
    service = Flask(__name__)

    @service.get("/threats")
    def get_threats():
        raise RuntimeError("local test detail")

    @service.get("/users")
    def get_users():
        return "users fixture"

    configure_threat_service(service)
    client = service.test_client()
    result = client.get("/threats")
    assert result.status_code == 500 and result.json == {"error": "Internal server error"}
    for path in ("/users", "/missing"):
        result = client.get(path)
        assert result.status_code == 404 and result.json == {"error": "Resource not found"}
