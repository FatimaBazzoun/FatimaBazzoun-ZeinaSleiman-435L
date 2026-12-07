"""
Secure configuration for the Sprint II containers of services 6, 7 and 9.
Author: Zeina Sleiman

The Sprint I application (app.py in the repository root) reads its settings from the
process environment when it is imported. This module checks that environment first,
so a container with a missing or weak setting stops with a clear message and exit
code 2 before any route is served. Secret values are never printed.
"""
import os
from urllib.parse import urlsplit

SERVICES = ("sources", "reports", "vulnerabilities", "playbooks")
ENVIRONMENTS = ("development", "production")
MIN_SECRET_LENGTH = 32
WEAK_SECRETS = {"secret", "changeme", "change-me", "password", "jwt-secret", "dev", "test"}


class ConfigError(Exception):
    """A setting is missing or not safe. The message never contains the secret value."""


def _flag(environ, name):
    value = environ.get(name, "0").strip().lower()
    if value not in ("0", "1", "true", "false"):
        raise ConfigError(f"{name} must be 0 or 1")
    return value in ("1", "true")


def _port(environ):
    raw = environ.get("S2_PORT", "8000").strip()
    if not raw.isdigit() or not 1 <= int(raw) <= 65535:
        raise ConfigError("S2_PORT must be a number from 1 to 65535")
    return int(raw)


def _source_url(environ):
    url = environ.get("REPORT_SOURCE_BASE_URL", "").strip()
    if not url:
        raise ConfigError("REPORT_SOURCE_BASE_URL is required for the reports service")
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ConfigError("REPORT_SOURCE_BASE_URL must be an http or https URL")
    if parsed.username or parsed.password:
        raise ConfigError("REPORT_SOURCE_BASE_URL must not contain a user name or password")
    return url.rstrip("/")


def load_settings(environ=None):
    """Return the checked settings. Raise ConfigError when a value is missing or unsafe."""
    environ = os.environ if environ is None else environ
    env = environ.get("S2_ENV", "development").strip().lower()
    if env not in ENVIRONMENTS:
        raise ConfigError("S2_ENV must be development or production")
    service = environ.get("S2_SERVICE", "").strip().lower()
    if service not in SERVICES:
        raise ConfigError("S2_SERVICE must be one of: " + ", ".join(SERVICES))

    secret = environ.get("JWT_SECRET_KEY", "")
    if not secret:
        raise ConfigError("JWT_SECRET_KEY is required")
    if env == "production":
        if len(secret) < MIN_SECRET_LENGTH:
            raise ConfigError(f"JWT_SECRET_KEY must have {MIN_SECRET_LENGTH} characters or more in production")
        if secret.strip().lower() in WEAK_SECRETS or len(set(secret)) < 8:
            raise ConfigError("JWT_SECRET_KEY is a known weak value")

    database = environ.get("SQLALCHEMY_DATABASE_URI", "").strip()
    if not database:
        raise ConfigError("SQLALCHEMY_DATABASE_URI is required")
    if env == "production" and database in ("sqlite://", "sqlite:///:memory:"):
        raise ConfigError("SQLALCHEMY_DATABASE_URI must be a persistent database in production")

    faults = _flag(environ, "S2_FAULT_INJECTION")
    settings = {
        "ENV": env,
        "SERVICE": service,
        "HOST": environ.get("S2_HOST", "127.0.0.1").strip() or "127.0.0.1",
        "PORT": _port(environ),
        "DATABASE_URI": database,
        "FAULT_INJECTION": faults,
        "PARALLEL_REPORT_SOURCES": _flag(environ, "S2_REPORT_PARALLEL") if "S2_REPORT_PARALLEL" in environ else True,
        "EAGER_PLAYBOOK_ACTIONS": _flag(environ, "S2_PLAYBOOK_EAGER") if "S2_PLAYBOOK_EAGER" in environ else True,
        "VULNERABILITY_INDEXES": _flag(environ, "S2_VULNERABILITY_INDEXES") if "S2_VULNERABILITY_INDEXES" in environ else True,
        "SECRET_LENGTH": len(secret),
        "REPORT_SOURCE_BASE_URL": _source_url(environ) if service == "reports" else None,
    }
    return settings


def safe_summary(settings):
    """One line for the start-up log. It shows that a key is set, never the key."""
    database = settings["DATABASE_URI"]
    if "@" in database:
        database = database.split("://", 1)[0] + "://<credentials hidden>@" + database.rsplit("@", 1)[1]
    parts = [
        f"env={settings['ENV']}", f"service={settings['SERVICE']}",
        f"listen={settings['HOST']}:{settings['PORT']}", f"database={database}",
        f"jwt_secret=<set, {settings['SECRET_LENGTH']} chars>",
        f"fault_injection={'on' if settings['FAULT_INJECTION'] else 'off'}",
    ]
    if settings["REPORT_SOURCE_BASE_URL"]:
        parts.append(f"report_sources={settings['REPORT_SOURCE_BASE_URL']}")
    return "configuration: " + " ".join(parts)
