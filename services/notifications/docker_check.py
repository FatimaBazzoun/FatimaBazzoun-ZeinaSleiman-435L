"""Verify that a disposable in-app notification survives a container restart."""

import json
import os
import sys
from urllib.request import Request, urlopen

from flask_jwt_extended import create_access_token

from app import ROLE_SECURITY_ADMINISTRATOR, User, app, db


def main(operation, fixture):
    if os.environ.get("SQLALCHEMY_DATABASE_URI") != "sqlite:////data/notifications.db":
        raise RuntimeError("Run this check only against the dedicated Notifications volume")
    with app.app_context():
        if operation == "create":
            db.session.add(User(full_name=fixture, username=fixture, email=f"{fixture}@notification-demo.example.test",
                                department="Security Lab", role=ROLE_SECURITY_ADMINISTRATOR,
                                account_status="Active", password_hash="docker-token-only-fixture"))
            db.session.commit()
        user = db.session.execute(db.select(User).where(User.username == fixture)).scalar_one()
        user_id = user.id
        token = create_access_token(identity=str(user_id))

    url = "http://127.0.0.1:8000/Fatima-Bazzoun-Zeina/notifications"
    headers = {"Authorization": f"Bearer {token}"}
    if operation == "create":
        data = json.dumps(dict(user_id=user_id, title=fixture, message="Disposable Docker record",
                               notification_type="System Notification", severity="Low")).encode()
        with urlopen(Request(url, data=data, headers=headers | {"Content-Type": "application/json"}), timeout=5) as response:
            assert response.status == 201 and json.load(response)["notification"]["title"] == fixture
            print(f"Created in-app notification {fixture}: HTTP {response.status}")
    elif operation == "verify":
        with urlopen(Request(f"{url}/user/{user_id}", headers=headers), timeout=5) as response:
            assert response.status == 200 and any(row["title"] == fixture for row in json.load(response))
            print(f"Same in-app notification {fixture} returned after restart: HTTP {response.status}")
    else:
        raise ValueError("Specify create or verify")


if __name__ == "__main__":
    main(*sys.argv[1:])
