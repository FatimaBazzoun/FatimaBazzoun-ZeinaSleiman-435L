"""
Pytest suite for the Secure Configuration Management enhancement (services 6, 7 and 9).
Author: Zeina Sleiman
"""
import subprocess
import sys

import pytest

from conftest import ROOT
from zeina_services.s2.settings import ConfigError, load_settings, safe_summary

GOOD = {"S2_ENV": "production", "S2_SERVICE": "vulnerabilities", "JWT_SECRET_KEY": "k9$Lm2#Qx7!Rt4@Wz8&Np3*Vb6^Hd1%Y",
        "SQLALCHEMY_DATABASE_URI": "sqlite:////data/sirms.db", "S2_HOST": "0.0.0.0", "S2_PORT": "8000"}


def test_valid_production_settings_load():
    settings = load_settings(GOOD)
    assert settings["ENV"] == "production" and settings["PORT"] == 8000 and settings["FAULT_INJECTION"] is False


@pytest.mark.parametrize("changes, message", [
    ({"JWT_SECRET_KEY": ""}, "JWT_SECRET_KEY is required"),
    ({"JWT_SECRET_KEY": "short-key"}, "32 characters"),
    ({"JWT_SECRET_KEY": "a" * 40}, "weak"),
    ({"SQLALCHEMY_DATABASE_URI": ""}, "SQLALCHEMY_DATABASE_URI is required"),
    ({"SQLALCHEMY_DATABASE_URI": "sqlite://"}, "persistent"),
    ({"S2_ENV": "staging"}, "S2_ENV"),
    ({"S2_SERVICE": "billing"}, "S2_SERVICE"),
    ({"S2_PORT": "70000"}, "S2_PORT"),
    ({"S2_PORT": "http"}, "S2_PORT"),
    ({"S2_FAULT_INJECTION": "maybe"}, "S2_FAULT_INJECTION"),
    ({"S2_SERVICE": "reports"}, "REPORT_SOURCE_BASE_URL is required"),
    ({"S2_SERVICE": "reports", "REPORT_SOURCE_BASE_URL": "ftp://sources"}, "http or https"),
    ({"S2_SERVICE": "reports", "REPORT_SOURCE_BASE_URL": "http://user:pw@sources:8000"}, "user name or password"),
])
def test_unsafe_or_missing_setting_is_refused(changes, message):
    with pytest.raises(ConfigError, match=message):
        load_settings({**GOOD, **changes})


def test_error_message_never_contains_the_secret():
    with pytest.raises(ConfigError) as error:
        load_settings({**GOOD, "JWT_SECRET_KEY": "short-key"})
    assert "short-key" not in str(error.value)


def test_development_accepts_a_short_key_for_local_work():
    assert load_settings({**GOOD, "S2_ENV": "development", "JWT_SECRET_KEY": "local"})["SECRET_LENGTH"] == 5


def test_reports_service_keeps_the_checked_source_url():
    settings = load_settings({**GOOD, "S2_SERVICE": "reports", "REPORT_SOURCE_BASE_URL": "http://sources:8000/api/"})
    assert settings["REPORT_SOURCE_BASE_URL"] == "http://sources:8000/api"


def test_summary_shows_that_a_key_is_set_but_not_its_value():
    summary = safe_summary(load_settings(GOOD))
    assert GOOD["JWT_SECRET_KEY"] not in summary and "jwt_secret=<set, 32 chars>" in summary
    assert "service=vulnerabilities" in summary and "fault_injection=off" in summary


def test_summary_hides_database_credentials():
    settings = load_settings({**GOOD, "SQLALCHEMY_DATABASE_URI": "postgresql://sirms:dbpass@db:5432/sirms"})
    summary = safe_summary(settings)
    assert "dbpass" not in summary and "db:5432/sirms" in summary


def test_service_process_exits_with_code_2_before_serving(tmp_path):
    environment = {**GOOD, "JWT_SECRET_KEY": "short-key", "PATH": "", "SYSTEMROOT": "C:\\Windows"}
    result = subprocess.run([sys.executable, "-m", "zeina_services.s2.serve"], cwd=ROOT, env=environment,
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 2 and "configuration error" in result.stderr
    assert "short-key" not in result.stderr and "Serving" not in result.stdout


def test_env_example_has_every_setting_and_no_real_secret():
    text = (ROOT / "zeina_services" / "s2" / ".env.example").read_text(encoding="utf-8")
    for name in ("S2_ENV", "JWT_SECRET_KEY", "SQLALCHEMY_DATABASE_URI", "REPORT_SOURCE_BASE_URL", "S2_FAULT_INJECTION"):
        assert name in text
    assert "JWT_SECRET_KEY=replace-with" in text
