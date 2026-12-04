"""Use a disposable account to verify asset persistence in the evidence container."""

import json
import os
import sys
from urllib.request import Request, urlopen

from flask_jwt_extended import create_access_token

from app import ROLE_SECURITY_ADMINISTRATOR, User, app, db


def main(operation, fixture_name):
    if os.environ.get("SQLALCHEMY_DATABASE_URI") != "sqlite:////data/assets.db":
        raise RuntimeError("Run this check only against the dedicated Assets volume")
    with app.app_context():
        if operation == "create":
            db.session.add(User(full_name=fixture_name, username=fixture_name,
                                email=f"{fixture_name}@asset-demo.example.test", department="Security Lab",
                                role=ROLE_SECURITY_ADMINISTRATOR, account_status="Active",
                                password_hash="docker-token-only-fixture"))
            db.session.commit()
        owner = db.session.execute(db.select(User).where(User.username == fixture_name)).scalar_one()
        token = create_access_token(identity=str(owner.id))

    url = "http://127.0.0.1:8000/Fatima-Bazzoun-Zeina/assets"
    headers = {"Authorization": f"Bearer {token}"}
    if operation == "create":
        data = json.dumps(dict(name=fixture_name, asset_type="Server", ip_address="198.51.100.42",
                               department="Security Lab", owner=fixture_name, criticality="High")).encode()
        with urlopen(Request(url, data=data, headers=headers | {"Content-Type": "application/json"}), timeout=5) as response:
            assert response.status == 201
            print(f"Created disposable asset {fixture_name}: HTTP {response.status}")
    elif operation == "verify":
        with urlopen(Request(url, headers=headers), timeout=5) as response:
            assert response.status == 200 and response.headers["X-Asset-Cache"] == "MISS"
            assert any(asset["name"] == fixture_name for asset in json.load(response))
            print(f"Same asset {fixture_name} returned after restart: HTTP {response.status}, cache MISS")
    else:
        raise ValueError("Specify create or verify")


if __name__ == "__main__":
    main(*sys.argv[1:])
