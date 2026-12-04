"""Check persistence of a synthetic threat record in the dedicated container."""

import json
import os
import sys
from urllib.request import Request, urlopen

from flask_jwt_extended import create_access_token

from app import ROLE_SECURITY_ADMINISTRATOR, User, app, db


def main(operation, fixture):
    if os.environ.get("SQLALCHEMY_DATABASE_URI") != "sqlite:////data/threats.db":
        raise RuntimeError("Run this check only against the dedicated Threat Intelligence volume")
    with app.app_context():
        if operation == "create":
            db.session.add(User(full_name=fixture, username=fixture, email=f"{fixture}@threat-demo.example.test",
                                department="Security Lab", role=ROLE_SECURITY_ADMINISTRATOR,
                                account_status="Active", password_hash="docker-token-only-fixture"))
            db.session.commit()
        user = db.session.execute(db.select(User).where(User.username == fixture)).scalar_one()
        token = create_access_token(identity=str(user.id))
    indicators = "http://127.0.0.1:8000/Fatima-Bazzoun-Zeina/threats"
    headers = {"Authorization": f"Bearer {token}"}
    value = f"{fixture}.example.test"
    if operation == "create":
        payload = json.dumps(dict(threat_type="Domain", threat_value=value, description="Synthetic Docker record",
                                  severity="Low", source="Local evidence fixture")).encode()
        with urlopen(Request(indicators, data=payload, headers=headers | {"Content-Type": "application/json"}), timeout=5) as response:
            assert response.status == 201 and json.load(response)["threat"]["threat_value"] == value
            print(f"Created synthetic indicator {value}: HTTP {response.status}")
    elif operation == "verify":
        request = Request(f"{indicators}/search?threat_value={value}", headers=headers)
        with urlopen(request, timeout=5) as response:
            assert response.status == 200 and any(row["threat_value"] == value for row in json.load(response))
            print(f"Same synthetic indicator {value} returned after restart: HTTP {response.status}")
    else:
        raise ValueError("Specify create or verify")


if __name__ == "__main__":
    main(*sys.argv[1:])
