"""Compare repeat requests with the Asset Management cache disabled and enabled."""

import os
import secrets
from statistics import median
from time import perf_counter

from flask_jwt_extended import create_access_token

from services.assets.cache import AssetListCache
from services.assets.serve import configure_assets_service


ASSET_COUNT = 1500
REQUESTS = 15
ROUNDS = 5
ASSET_LIST = "/Fatima-Bazzoun-Zeina/assets"


def request_time(client, headers, expected):
    start = perf_counter()
    for _ in range(REQUESTS):
        response = client.get(ASSET_LIST, headers=headers)
        assert response.status_code == 200 and response.headers["X-Asset-Cache"] == expected
    return (perf_counter() - start) * 1000 / REQUESTS


def isolated_database():
    os.environ["PYTHON_DOTENV_DISABLED"] = "1"
    os.environ["SQLALCHEMY_DATABASE_URI"] = "sqlite://"
    os.environ["JWT_SECRET_KEY"] = secrets.token_hex(32)


def seed_inventory():
    from app import app, Asset, db, ROLE_AUDITOR, User

    with app.app_context():
        assert db.engine.url.database in (None, "", ":memory:")
        db.create_all()
        reader = User(full_name="Benchmark Reader", username="benchmark_reader",
                      email="reader@example.test", password_hash="fixture-token-only",
                      department="Security", role=ROLE_AUDITOR, account_status="Active")
        db.session.add(reader)
        db.session.add_all(Asset(name=f"Synthetic server {index}", asset_type="Server",
                                 ip_address="198.51.100.10", department="Security",
                                 owner="Benchmark Reader", criticality="High", status="Active")
                           for index in range(ASSET_COUNT))
        db.session.commit()
        return {"Authorization": f"Bearer {create_access_token(identity=str(reader.id))}"}


def main():
    isolated_database()
    headers = seed_inventory()
    from app import app

    warm_cache = AssetListCache()
    disabled = AssetListCache(0)
    configure_assets_service(app, warm_cache)
    client = app.test_client()
    first = client.get(ASSET_LIST, headers=headers)
    assert first.status_code == 200 and first.headers["X-Asset-Cache"] == "MISS"
    assert len(first.get_json()) == ASSET_COUNT
    hit = client.get(ASSET_LIST, headers=headers)
    assert hit.headers["X-Asset-Cache"] == "HIT" and first.data == hit.data

    modes = {"Disabled": (disabled, "MISS"), "Warm": (warm_cache, "HIT")}
    results = {mode: [] for mode in modes}
    for round_index in range(ROUNDS):
        order = tuple(modes) if round_index % 2 == 0 else tuple(reversed(modes))
        for mode in order:
            cache, expected = modes[mode]
            app.extensions["asset_list_cache"] = cache
            if mode == "Warm":
                assert client.get(ASSET_LIST, headers=headers).status_code == 200
            results[mode].append(request_time(client, headers, expected))

    print(f"Workload: {ASSET_COUNT} assets, {ROUNDS} rounds of {REQUESTS} authenticated GET requests per mode")
    print(f"First request: {first.headers['X-Asset-Cache']}; repeat: {hit.headers['X-Asset-Cache']}; identical response bytes")
    for mode, durations in results.items():
        print(f"{mode} cache median: {median(durations):.2f} ms per request")
        print("  Round averages: " + ", ".join(f"{value:.2f}" for value in durations) + " ms")


if __name__ == "__main__":
    main()
