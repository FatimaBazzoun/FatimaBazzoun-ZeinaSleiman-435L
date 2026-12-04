"""Run the Threat Intelligence records service in a dedicated process."""

import logging
import os

from flask import jsonify, request
from waitress import serve


THREAT_ENDPOINTS = frozenset({
    "create_threat", "get_threats", "search_threats", "get_threat", "update_threat", "delete_threat",
})


def configure_threat_service(application, *, endpoints=THREAT_ENDPOINTS):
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
    configure_threat_service(app)
    with app.app_context():
        db.create_all()
    serve(app, host=os.getenv("THREATS_HOST", "127.0.0.1"), port=int(os.getenv("THREATS_PORT", "5104")))


if __name__ == "__main__":
    main()
