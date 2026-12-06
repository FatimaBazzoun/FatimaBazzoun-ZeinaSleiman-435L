"""
Application configuration.
Author: Zeina Sleiman
"""
import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    # SQLite database file stored in the project folder (database/sirms.db)
    SQLALCHEMY_DATABASE_URI = "sqlite:///" + os.path.join(BASE_DIR, "database", "sirms.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    # Secret used to sign JWT tokens. Override with env var in production.
    SECRET_KEY = os.environ.get("SIRMS_SECRET_KEY", "sirms-dev-secret-key-change-me-in-production-2026")
    JWT_EXPIRY_HOURS = 8
