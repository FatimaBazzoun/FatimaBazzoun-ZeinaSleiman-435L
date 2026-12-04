from flask import Flask
import pytest

from services.assets.cache import AssetListCache
from services.assets.serve import configure_assets_service
from test_asset_security import api, app, db, send  # noqa: F401


def test_cached_list_keeps_role_checks_and_reflects_each_mutation(api, monkeypatch):
    monkeypatch.setitem(app.extensions, "asset_list_cache", AssetListCache())
    first = send(api, "list")
    hit = send(api, "list", "auditor", prefix="")
    assert first.headers["X-Asset-Cache"] == "MISS"
    assert hit.headers["X-Asset-Cache"] == "HIT"
    assert hit.headers["Cache-Control"] == "no-store"
    assert hit.get_json() == first.get_json()

    assert send(api, "list", "employee").status_code == 403
    assert send(api, "list", headers={}).status_code == 401

    assert send(api, "create").status_code == 201
    after_create = send(api, "list")
    assert after_create.headers["X-Asset-Cache"] == "MISS"
    assert len(after_create.get_json()) == 2

    assert send(api, "update").status_code == 200
    after_update = send(api, "list")
    assert after_update.headers["X-Asset-Cache"] == "MISS"
    assert after_update.get_json()[0]["name"] == "Updated asset"

    assert send(api, "delete").status_code == 200
    after_delete = send(api, "list")
    assert after_delete.headers["X-Asset-Cache"] == "MISS"
    assert [asset["name"] for asset in after_delete.get_json()] == ["Another asset"]


def test_failed_audit_write_keeps_the_cached_committed_list(api, monkeypatch):
    monkeypatch.setitem(app.extensions, "asset_list_cache", AssetListCache())
    first = send(api, "list")
    with app.app_context(), db.engine.begin() as connection:
        connection.exec_driver_sql("""
            CREATE TRIGGER asset_demo_audit_unavailable BEFORE INSERT ON audit_log
            BEGIN SELECT RAISE(ABORT, 'test audit store unavailable'); END
        """)
    assert send(api, "update").status_code == 503
    after_failure = send(api, "list")
    assert after_failure.headers["X-Asset-Cache"] == "HIT"
    assert after_failure.get_json() == first.get_json()
    assert send(api, "one").get_json() == first.get_json()[0]


def test_asset_list_cache_expiry_toggle_and_size_cap():
    now = 0
    cache = AssetListCache(5, max_bytes=4, clock=lambda: now)
    assert cache.get(lambda: b"[]") == (b"[]", "MISS")
    assert cache.get(lambda: b"[1]") == (b"[]", "HIT")
    now = 5
    assert cache.get(lambda: b"[1,2]") == (b"[1,2]", "MISS")
    assert cache.get(lambda: b"[3]") == (b"[3]", "MISS")

    disabled = AssetListCache(0)
    assert disabled.get(lambda: b"[]") == (b"[]", "MISS")
    assert disabled.get(lambda: b"[1]") == (b"[1]", "MISS")


def test_dedicated_service_handles_missing_routes_and_unexpected_errors():
    service = Flask(__name__)

    @service.get("/assets")
    def get_assets():
        raise RuntimeError("private fixture detail")

    @service.get("/users")
    def get_users():
        return "users fixture"

    configure_assets_service(service, AssetListCache())
    client = service.test_client()
    failure = client.get("/assets")
    assert failure.status_code == 500
    assert failure.json == {"error": "Internal server error"}
    for route in ("/users", "/missing"):
        missing = client.get(route)
        assert missing.status_code == 404
        assert missing.json == {"error": "Resource not found"}
