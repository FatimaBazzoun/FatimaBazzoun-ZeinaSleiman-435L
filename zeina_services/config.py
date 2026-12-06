"""
Application configuration.
Author: Zeina Sleiman

Sprint II - Secure Configuration Management
-------------------------------------------
No credential or signing key is stored in the source code. Every setting is
read from the process environment (optionally loaded from a local `.env`
file that is never committed). See `.env.example` for the list of settings.

  SIRMS_ENV                  development | testing | production
  SIRMS_SECRET_KEY           key used to sign new JWT tokens (required in production)
  SIRMS_SECRET_KEY_PREVIOUS  old key, still accepted for verification during a rotation
  SIRMS_DATABASE_URI         SQLAlchemy database URI
  SIRMS_SERVICES             comma list of services to load: users,assets,incidents
  SIRMS_DEPENDENCY_URLS      comma list of name=url health URLs this service needs
  SIRMS_FAULT_INJECTION      1 enables the X-Simulate-Fault header (demo only)
"""
import os
import secrets

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
ALL_SERVICES = ("users", "assets", "incidents")
MIN_KEY_LENGTH = 32


class ConfigError(RuntimeError):
    """Raised at start-up when the configuration is not safe to run with."""


def load_env_file(path=None, environ=None):
    """Load KEY=VALUE lines from a .env file. Real environment values win."""
    environ = os.environ if environ is None else environ
    path = path or os.path.join(BASE_DIR, ".env")
    if not os.path.isfile(path):
        return False
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))
    return True


def _parse_services(raw):
    names = [n.strip().lower() for n in raw.split(",") if n.strip()]
    unknown = [n for n in names if n not in ALL_SERVICES]
    if unknown or not names:
        raise ConfigError(f"SIRMS_SERVICES must be a comma list of {ALL_SERVICES}; got '{raw}'")
    return tuple(names)


def _parse_dependencies(raw):
    deps = {}
    for item in raw.split(","):
        if item.strip():
            if "=" not in item:
                raise ConfigError("SIRMS_DEPENDENCY_URLS entries must look like name=url")
            name, url = item.split("=", 1)
            deps[name.strip()] = url.strip()
    return deps


def load_config(environ=None):
    """Build the configuration dictionary from the environment and validate it."""
    environ = os.environ if environ is None else environ
    env_name = environ.get("SIRMS_ENV", "development").strip().lower()
    if env_name not in ("development", "testing", "production"):
        raise ConfigError(f"SIRMS_ENV must be development, testing or production; got '{env_name}'")

    secret = environ.get("SIRMS_SECRET_KEY", "")
    key_source = "environment"
    if not secret:
        if env_name == "production":
            raise ConfigError("SIRMS_SECRET_KEY is not set. The service does not start in "
                              "production without a signing key.")
        # Development only: a random key for this process. Nothing is hardcoded.
        secret = secrets.token_urlsafe(48)
        key_source = "generated-for-this-process"
    if len(secret) < MIN_KEY_LENGTH:
        raise ConfigError(f"SIRMS_SECRET_KEY must have at least {MIN_KEY_LENGTH} characters.")

    previous = environ.get("SIRMS_SECRET_KEY_PREVIOUS", "")
    if previous and len(previous) < MIN_KEY_LENGTH:
        raise ConfigError(f"SIRMS_SECRET_KEY_PREVIOUS must have at least {MIN_KEY_LENGTH} characters.")

    default_db = "sqlite:///" + os.path.join(BASE_DIR, "database", "sirms.db")
    return {
        "ENV_NAME": env_name,
        "TESTING": env_name == "testing",
        "SQLALCHEMY_DATABASE_URI": environ.get("SIRMS_DATABASE_URI", default_db),
        "SQLALCHEMY_TRACK_MODIFICATIONS": False,
        "SECRET_KEY": secret,
        "SECRET_KEY_PREVIOUS": previous or None,
        "SECRET_KEY_SOURCE": key_source,
        "JWT_EXPIRY_HOURS": int(environ.get("SIRMS_JWT_EXPIRY_HOURS", "8")),
        "SERVICES": _parse_services(environ.get("SIRMS_SERVICES", ",".join(ALL_SERVICES))),
        "DEPENDENCY_URLS": _parse_dependencies(environ.get("SIRMS_DEPENDENCY_URLS", "")),
        "DEPENDENCY_TIMEOUT_SECONDS": float(environ.get("SIRMS_DEPENDENCY_TIMEOUT", "2")),
        "FAULT_INJECTION": environ.get("SIRMS_FAULT_INJECTION", "0") == "1",
    }


def safe_summary(config):
    """Configuration report that is safe to print: secrets are never shown."""
    return {
        "environment": config["ENV_NAME"],
        "services": list(config["SERVICES"]),
        "secret_key": f"set ({len(config['SECRET_KEY'])} chars, {config['SECRET_KEY_SOURCE']})",
        "previous_secret_key": "set" if config.get("SECRET_KEY_PREVIOUS") else "not set",
        "database": config["SQLALCHEMY_DATABASE_URI"].split("://", 1)[0],
        "dependencies": sorted(config["DEPENDENCY_URLS"]),
        "fault_injection": config["FAULT_INJECTION"],
    }
