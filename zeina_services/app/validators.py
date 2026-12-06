"""
Input validation and sanitization helpers shared by all services.
Author: Zeina Sleiman

Every service validates:
  - that the request body is JSON and not empty
  - that required fields are present and non-empty
  - formats (email, IP address, password strength)
  - that enumerated values (roles, severities, statuses...) are valid

SQL injection is prevented structurally: every query goes through
SQLAlchemy ORM parameter binding, never through string concatenation.
"""
import ipaddress
import re

from flask import request

from app.errors import APIError

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,30}$")


def get_json_body() -> dict:
    """Return the JSON body or raise a clean 400 if missing/invalid/empty."""
    if not request.is_json:
        raise APIError("Request body must be JSON (set Content-Type: application/json)", 400)
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        raise APIError("Request body must be a JSON object", 400)
    if len(data) == 0:
        raise APIError("Request body is empty", 400)
    return data


def require_fields(data: dict, fields) -> dict:
    """Ensure all required fields exist and are not blank. Strips strings."""
    missing = []
    cleaned = {}
    for f in fields:
        value = data.get(f)
        if isinstance(value, str):
            value = value.strip()
        if value is None or value == "":
            missing.append(f)
        cleaned[f] = value
    if missing:
        raise APIError("Missing required fields", 400, {"missing_fields": missing})
    return cleaned


def clean_string(value, field, max_len=255):
    if value is None:
        return None
    if not isinstance(value, str):
        raise APIError(f"Field '{field}' must be a string", 400)
    value = value.strip()
    if len(value) > max_len:
        raise APIError(f"Field '{field}' must be at most {max_len} characters", 400)
    return value


def validate_choice(value, field, choices):
    """Case-insensitive match against an allowed list; returns canonical value."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise APIError(f"Field '{field}' must be a string", 400)
    for choice in choices:
        if value.strip().lower() == choice.lower():
            return choice
    raise APIError(f"Invalid value for '{field}'", 400,
                   {"allowed_values": list(choices), "received": value})


def validate_email(value):
    value = clean_string(value, "email", 120)
    if not EMAIL_RE.match(value):
        raise APIError("Invalid email format", 400, {"received": value})
    return value.lower()


def validate_username(value):
    value = clean_string(value, "username", 30)
    if not USERNAME_RE.match(value):
        raise APIError("Username must be 3-30 characters using letters, digits, '_', '.' or '-'", 400)
    return value


def validate_password(value):
    if not isinstance(value, str):
        raise APIError("Password must be a string", 400)
    problems = []
    if len(value) < 8:
        problems.append("at least 8 characters")
    if not re.search(r"[A-Z]", value):
        problems.append("one uppercase letter")
    if not re.search(r"[a-z]", value):
        problems.append("one lowercase letter")
    if not re.search(r"\d", value):
        problems.append("one digit")
    if problems:
        raise APIError("Password does not meet requirements", 400,
                       {"password_must_contain": problems})
    return value


def validate_ip(value):
    value = clean_string(value, "ip_address", 45)
    try:
        ipaddress.ip_address(value)
    except ValueError:
        raise APIError("Invalid IP address format", 400, {"received": value})
    return value


def validate_int(value, field):
    if isinstance(value, bool):
        raise APIError(f"Field '{field}' must be an integer", 400)
    try:
        return int(value)
    except (TypeError, ValueError):
        raise APIError(f"Field '{field}' must be an integer", 400)
