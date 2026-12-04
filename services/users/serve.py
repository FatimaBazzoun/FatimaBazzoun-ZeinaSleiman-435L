"""Run the Users routes in a dedicated Flask/Waitress service process."""

import logging
import os

from flask import jsonify, request
from waitress import serve

from services.users.rate_limit import LoginRateLimit


USER_ENDPOINTS = {
    "login", "register_user", "update_user", "delete_user", "get_users",
    "get_user_by_username", "get_roles", "get_user_role", "assign_user_role",
    "update_user_role", "remove_user_role",
}


def configure_users_service(application, limiter):
    @application.before_request
    def check_users_route():
        if request.endpoint is not None and request.endpoint not in USER_ENDPOINTS:
            return jsonify(error="Resource not found"), 404
        if request.endpoint == "login" and request.method == "POST":
            delay = limiter.retry_after(request.remote_addr or "unknown")
            if delay:
                return jsonify(error="Too many login requests"), 429, {"Retry-After": str(delay)}

    @application.errorhandler(404)
    def missing_route(_error):
        return jsonify(error="Resource not found"), 404

    @application.errorhandler(500)
    def internal_error(_error):
        return jsonify(error="Internal server error"), 500


def main():
    from app import app, db

    logging.basicConfig(level=logging.INFO)
    limiter = LoginRateLimit(int(os.getenv("USERS_LOGIN_LIMIT", "10")),
                             int(os.getenv("USERS_LOGIN_WINDOW_SECONDS", "60")))
    configure_users_service(app, limiter)
    with app.app_context():
        db.create_all()
    serve(app, host=os.getenv("USERS_HOST", "127.0.0.1"), port=int(os.getenv("USERS_PORT", "5101")))


if __name__ == "__main__":
    main()
