"""
Consistent error handling for every service.
Author: Zeina Sleiman

All errors are returned in the same JSON shape required by the project:
    { "status": "error", "message": "..." }

Sprint II status codes
----------------------
400  invalid input, missing fields, malformed JSON
401  no token, bad token or expired token
403  valid token, but the role is not permitted
404  the resource or route does not exist
500  unexpected error: the client gets a generic message and a reference id;
     the stack trace goes only to the server log
503  a required dependency (database or another service) is not available
"""
import uuid

from flask import jsonify
from sqlalchemy.exc import DBAPIError, OperationalError
from werkzeug.exceptions import HTTPException


class APIError(Exception):
    """Raise anywhere in a service to return a clean JSON error."""

    def __init__(self, message, status_code=400, details=None):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.details = details


class ServiceUnavailable(APIError):
    """A required dependency cannot process requests at this time."""

    def __init__(self, message="Service temporarily unavailable. Try again later.", details=None):
        super().__init__(message, 503, details)


def error_response(message, status_code=400, details=None):
    body = {"status": "error", "message": message}
    if details:
        body["details"] = details
    return jsonify(body), status_code


def register_error_handlers(app):
    from app.extensions import db

    @app.errorhandler(APIError)
    def handle_api_error(err):
        response = error_response(err.message, err.status_code, err.details)
        if err.status_code == 503:
            response[0].headers["Retry-After"] = "30"
        return response

    @app.errorhandler(HTTPException)
    def handle_http_error(err):
        # 404 for unknown routes, 405 wrong method, 400 bad JSON, etc.
        return error_response(err.description or err.name, err.code)

    @app.errorhandler(OperationalError)
    def handle_database_unavailable(err):
        # The database cannot be reached or is locked. Details stay in the log.
        db.session.rollback()
        app.logger.error("Database unavailable: %s", type(err.orig).__name__)
        response = error_response("Service temporarily unavailable. Try again later.", 503,
                                  {"dependency": "database"})
        response[0].headers["Retry-After"] = "30"
        return response

    @app.errorhandler(Exception)
    def handle_unexpected(err):
        if isinstance(err, DBAPIError):
            db.session.rollback()
        reference = uuid.uuid4().hex[:12]
        app.logger.exception("Unhandled error (reference %s)", reference)
        return error_response("Internal server error", 500, {"reference": reference})
