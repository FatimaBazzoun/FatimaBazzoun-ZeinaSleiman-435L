"""
Consistent error handling for every service.
Author: Zeina Sleiman

All errors are returned in the same JSON shape required by the project:
    { "status": "error", "message": "..." }
"""
from flask import jsonify
from werkzeug.exceptions import HTTPException


class APIError(Exception):
    """Raise anywhere in a service to return a clean JSON error."""

    def __init__(self, message, status_code=400, details=None):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.details = details


def error_response(message, status_code=400, details=None):
    body = {"status": "error", "message": message}
    if details:
        body["details"] = details
    return jsonify(body), status_code


def register_error_handlers(app):
    @app.errorhandler(APIError)
    def handle_api_error(err):
        return error_response(err.message, err.status_code, err.details)

    @app.errorhandler(HTTPException)
    def handle_http_error(err):
        # 404 for unknown routes, 405 wrong method, 400 bad JSON, etc.
        return error_response(err.description or err.name, err.code)

    @app.errorhandler(Exception)
    def handle_unexpected(err):
        app.logger.exception("Unhandled error")
        return error_response("Internal server error", 500)
