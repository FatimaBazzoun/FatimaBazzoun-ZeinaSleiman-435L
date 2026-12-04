"""Run the Notification and Alert Management records service in a dedicated process."""

import logging
import os

from flask import jsonify, request
from waitress import serve


NOTIFICATION_ENDPOINTS = frozenset({
    "create_notification", "get_user_notifications", "search_notifications", "get_notification", "mark_notification_read", "delete_notification",
})


def configure_notification_service(application, *, endpoints=NOTIFICATION_ENDPOINTS):
    @application.before_request
    def restrict_routes():
        if request.endpoint is not None and request.endpoint not in endpoints:
            return jsonify(error="Resource not found"), 404

    @application.errorhandler(404)
    def missing_route(_error):
        return jsonify(error="Resource not found"), 404

    @application.errorhandler(500)
    def internal_error(_error):
        return jsonify(error="Internal server error"), 500


def main():
    from app import app, db

    logging.basicConfig(level=logging.INFO)
    configure_notification_service(app)
    with app.app_context():
        db.create_all()
    serve(app, host=os.getenv("NOTIFICATIONS_HOST", "127.0.0.1"), port=int(os.getenv("NOTIFICATIONS_PORT", "5108")))


if __name__ == "__main__":
    main()
