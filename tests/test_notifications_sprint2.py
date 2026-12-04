from flask import Flask

from services.notifications.serve import configure_notification_service
from test_notification_management import api, send  # noqa: F401


def test_notification_list_and_search_preserve_ownership_and_serialized_results(api):
    notification = send(api, "one", "analyst").json
    assert send(api, "user", "analyst").json == [notification]
    assert send(api, "search", "analyst").json == [notification]
    assert len(send(api, "search", "auditor").json) == 4
    read = send(api, "read", "analyst").json["notification"]
    assert read["status"] == "Read" and read["read_at"]
    assert send(api, "user", "analyst").json == [read]
    assert send(api, "search", "analyst").json == [read]


def test_dedicated_service_filters_routes_and_returns_generic_errors():
    service = Flask(__name__)

    @service.get("/notifications")
    def search_notifications():
        raise RuntimeError("internal fixture error")

    @service.get("/users")
    def get_users():
        return "users fixture"

    configure_notification_service(service)
    client = service.test_client()
    failure = client.get("/notifications")
    assert failure.status_code == 500 and failure.json == {"error": "Internal server error"}
    for path in ("/users", "/missing"):
        missing = client.get(path)
        assert missing.status_code == 404 and missing.json == {"error": "Resource not found"}
