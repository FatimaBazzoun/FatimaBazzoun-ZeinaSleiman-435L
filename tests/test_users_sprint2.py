from flask import Flask
import pytest

from services.users.rate_limit import LoginRateLimit
from services.users.serve import configure_users_service


def test_login_limit_uses_client_address_and_resets_after_window():
    now = 0
    app = Flask(__name__)
    app.add_url_rule("/login", "login", lambda: ("accepted", 200), methods=["POST"])
    configure_users_service(app, LoginRateLimit(2, 30, clock=lambda: now))

    client = app.test_client()
    assert client.post("/login").status_code == 200
    assert client.post("/login").status_code == 200
    limited = client.post("/login", headers={"X-Forwarded-For": "192.0.2.2"})
    assert limited.status_code == 429
    assert limited.get_json() == {"error": "Too many login requests"}
    assert limited.headers["Retry-After"] == "30"
    assert client.post("/login", environ_overrides={"REMOTE_ADDR": "192.0.2.2"}).status_code == 200

    now = 30
    assert client.post("/login").status_code == 200


def test_full_limiter_stays_bounded_and_recovers():
    now = 0
    limiter = LoginRateLimit(1, 10, capacity=2, clock=lambda: now)
    assert limiter.retry_after("one") == 0
    now = 3
    assert limiter.retry_after("two") == 0
    assert limiter.retry_after("three") == 7
    assert limiter.retry_after("two") == 10
    now = 10
    assert limiter.retry_after("three") == 0


@pytest.mark.parametrize("attempts,window", [(0, 60), (10, 0)])
def test_invalid_limiter_configuration_is_rejected(attempts, window):
    with pytest.raises(ValueError, match="positive"):
        LoginRateLimit(attempts, window)


def test_service_returns_safe_json_errors_and_filters_other_routes():
    app = Flask(__name__)

    @app.get("/users")
    def get_users():
        raise RuntimeError("private fixture detail")

    @app.get("/incidents")
    def get_incidents():
        return "incident service"

    configure_users_service(app, LoginRateLimit(10, 60))
    client = app.test_client()
    failure = client.get("/users")
    assert failure.status_code == 500
    assert failure.get_json() == {"error": "Internal server error"}
    for path in ("/incidents", "/not-a-route"):
        missing = client.get(path)
        assert missing.status_code == 404
        assert missing.get_json() == {"error": "Resource not found"}
