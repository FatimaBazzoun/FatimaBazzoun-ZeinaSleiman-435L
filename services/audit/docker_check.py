"""Check persistence using a disposable audit record in the evidence container."""

import json
import os
import sys
from urllib.request import Request, urlopen

from flask_jwt_extended import create_access_token

from app import ROLE_SECURITY_ADMINISTRATOR, User, app, db


def main(operation, fixture):
    if os.environ.get("SQLALCHEMY_DATABASE_URI") != "sqlite:////data/audit.db":
        raise RuntimeError("Run this check only against the dedicated Audit volume")
    with app.app_context():
        if operation == "create":
            db.session.add(User(full_name=fixture, username=fixture, email=f"{fixture}@audit-demo.example.test",
                                department="Security Lab", role=ROLE_SECURITY_ADMINISTRATOR,
                                account_status="Active", password_hash="docker-token-only-fixture"))
            db.session.commit()
        user = db.session.execute(db.select(User).where(User.username == fixture)).scalar_one()
        user_id = user.id
        token = create_access_token(identity=str(user_id))

    logs = "http://127.0.0.1:8000/Fatima-Bazzoun-Zeina/logs"
    headers = {"Authorization": f"Bearer {token}"}
    if operation == "create":
        payload = json.dumps(dict(user_id=user_id, action=fixture, description="Disposable Docker persistence record",
                                  severity="Information", related_service="Security Audit Logging")).encode()
        with urlopen(Request(logs, data=payload, headers=headers | {"Content-Type": "application/json"}), timeout=5) as response:
            assert response.status == 201
            assert json.load(response)["log"]["action"] == fixture
            print(f"Created audit record {fixture}: HTTP {response.status}")
    elif operation == "verify":
        with urlopen(Request(f"{logs}/user/{user_id}", headers=headers), timeout=5) as response:
            assert response.status == 200
            assert any(entry["action"] == fixture for entry in json.load(response))
            print(f"Same audit record {fixture} returned after restart: HTTP {response.status}")
    else:
        raise ValueError("Specify create or verify")


if __name__ == "__main__":
    main(*sys.argv[1:])
