"""Read-only report aggregation through existing service APIs, never direct table counts."""
from collections import Counter
from datetime import datetime, timezone
import json
from urllib.parse import urlsplit
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener


SEVERITIES = ("Low", "Medium", "High", "Critical")
INCIDENT_STATUSES = ("Open", "Under Investigation", "Mitigated", "Resolved", "Closed")
VULNERABILITY_STATUSES = ("Open", "Under Investigation", "In Progress", "Resolved", "Closed")
ASSET_TYPES = ("Server", "Workstation", "Database", "Application", "Network Device", "Cloud Resource")
THREAT_TYPES = ("IP Address", "Domain", "File Hash", "Malware Signature", "Other Indicators")
LOG_SEVERITIES = ("Information", "Warning", "Error", "Critical")
SOURCE_PATHS = {"users": "/users", "assets": "/assets", "incidents": "/incidents",
                "threats": "/threats", "activity": "/logs"}


class ReportSourceError(Exception):
    def __init__(self, source, message, status=503):
        super().__init__(message)
        self.source, self.status = source, status


def configured_sources(environment):
    base = environment.get("REPORT_SOURCE_BASE_URL", "http://127.0.0.1:5000/Fatima-Bazzoun-Zeina").rstrip("/")
    sources = {name: environment.get("REPORT_" + name.upper() + "_URL", base + path)
               for name, path in SOURCE_PATHS.items()}
    # Service 7 now supplies this real API; an explicit empty override still disables it.
    sources["vulnerabilities"] = environment.get("REPORT_VULNERABILITIES_URL", base + "/vulnerabilities")
    return sources


class NoReportRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class ReportAPIClient:
    """Forward the verified caller's JWT only to trusted operator-configured sources."""
    def __init__(self, sources, authorization):
        self.sources, self.authorization = sources, authorization

    def fetch(self, source):
        url = self.sources.get(source)
        if not url:
            raise ReportSourceError(source, "Required report source is not configured or implemented")
        if not isinstance(url, str):
            raise ReportSourceError(source, "Report source configuration is invalid")
        try:
            parsed = urlsplit(url)
        except ValueError as error:
            raise ReportSourceError(source, "Report source configuration is invalid") from error
        if (parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username
                or parsed.password or parsed.query or parsed.fragment):
            raise ReportSourceError(source, "Report source configuration is invalid")
        try:
            outgoing = Request(url, headers={"Authorization": self.authorization, "Accept": "application/json"}, method="GET")
            with build_opener(NoReportRedirects()).open(outgoing, timeout=4) as response:
                if response.status != 200:
                    status = 503 if response.status >= 500 or response.status == 404 else 502
                    raise ReportSourceError(source, "Required report source did not return a successful response", status)
                media_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
                if media_type != "application/json" and not media_type.endswith("+json"):
                    raise ReportSourceError(source, "Report source returned an invalid response", 502)
                content = bytearray()
                while chunk := response.read(65536):
                    content.extend(chunk)
                    if len(content) > 8 * 1024 * 1024:
                        raise ReportSourceError(source, "Report source response exceeds the supported size", 502)
                payload = json.loads(content)
        except HTTPError as error:
            status = 503 if error.code >= 500 or error.code == 404 else 502
            error.close()
            raise ReportSourceError(source, "Required report source did not return a successful response", status) from error
        except (URLError, OSError) as error:
            raise ReportSourceError(source, "Required report source is unavailable") from error
        except (ValueError, UnicodeError) as error:
            raise ReportSourceError(source, "Report source returned invalid JSON", 502) from error
        if source == "users":
            payload = payload.get("users") if isinstance(payload, dict) else None
        if not isinstance(payload, list):
            raise ReportSourceError(source, "Report source returned an incompatible record list", 502)
        return payload


def valid_id(value):
    return type(value) is int and 0 < value <= 9223372036854775807


def utc_timestamp(value, source):
    try:
        if not isinstance(value, str):
            raise ValueError
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError
        return parsed.astimezone(timezone.utc)
    except ValueError as error:
        raise ReportSourceError(source, "Report source contains an invalid timestamp", 502) from error


class SecurityReportsService:
    def __init__(self, client):
        self.client = client

    def records(self, source):
        rows = self.client.fetch(source)
        identifiers = set()
        for row in rows:
            if not isinstance(row, dict) or not valid_id(row.get("id")) or row["id"] in identifiers:
                raise ReportSourceError(source, "Report source contains invalid or duplicate record identifiers", 502)
            identifiers.add(row["id"])
            choices = {
                "assets": {"asset_type": ASSET_TYPES, "criticality": SEVERITIES},
                "incidents": {"severity": SEVERITIES, "status": INCIDENT_STATUSES},
                "threats": {"severity": SEVERITIES, "threat_type": THREAT_TYPES},
                "vulnerabilities": {"severity": SEVERITIES, "status": VULNERABILITY_STATUSES},
                "activity": {"severity": LOG_SEVERITIES},
            }.get(source, {})
            if any(not isinstance(row.get(key), str) or row[key] not in values for key, values in choices.items()):
                raise ReportSourceError(source, "Report source contains incompatible category values", 502)
            if source in ("threats", "activity"):
                utc_timestamp(row.get("date_added" if source == "threats" else "timestamp"), source)
            if source == "activity" and ("user_id" not in row or (row["user_id"] is not None and not valid_id(row["user_id"]))):
                raise ReportSourceError(source, "Report source contains an invalid user reference", 502)
            if source == "activity" and any(not isinstance(row.get(key), str) or not row[key].strip()
                                             for key in ("action", "related_service")):
                raise ReportSourceError(source, "Report source contains invalid activity fields", 502)
        return rows

    @staticmethod
    def grouped(rows, key, choices):
        counts = Counter(row[key] for row in rows)
        return {value: counts[value] for value in choices}

    @staticmethod
    def recent(rows, date_key, source, fields):
        ordered = sorted(rows, key=lambda row: (utc_timestamp(row[date_key], source), row["id"]), reverse=True)
        # Explicit projections never leak extra User credentials or upstream fields.
        return [{key: row[key] for key in fields} for row in ordered[:10]]

    def generate(self, kind):
        if kind == "summary":
            users, assets, incidents, threats, activity = [self.records(name) for name in SOURCE_PATHS]
            result = {"users": len(users), "assets": len(assets), "incidents": len(incidents), "threats": len(threats),
                      "open_incidents": sum(row["status"] == "Open" for row in incidents),
                      "critical_threats": sum(row["severity"] == "Critical" for row in threats),
                      "recent_security_activities": self.recent(activity, "timestamp", "activity",
                          ("id", "user_id", "action", "timestamp", "severity", "related_service"))}
        elif kind == "incidents":
            rows = self.records(kind)
            result = {"total_incidents": len(rows), "incidents_by_severity": self.grouped(rows, "severity", SEVERITIES),
                      "incidents_by_status": self.grouped(rows, "status", INCIDENT_STATUSES)}
        elif kind == "assets":
            rows = self.records(kind)
            result = {"total_assets": len(rows), "critical_assets": sum(row["criticality"] == "Critical" for row in rows),
                      "assets_by_type": self.grouped(rows, "asset_type", ASSET_TYPES)}
        elif kind == "threats":
            rows = self.records(kind)
            # Keep the required indicator fields only; source validation guarantees enums/dates.
            fields = ("id", "threat_type", "threat_value", "description", "severity", "source", "date_added")
            if any(any(key not in row or not isinstance(row[key], str) for key in fields if key != "id") for row in rows):
                raise ReportSourceError(kind, "Threat source is missing required indicator fields", 502)
            result = {"total_threats": len(rows), "threats_by_severity": self.grouped(rows, "severity", SEVERITIES),
                      "threats_by_type": self.grouped(rows, "threat_type", THREAT_TYPES),
                      "recent_threats": self.recent(rows, "date_added", kind, fields)}
        elif kind == "vulnerabilities":
            rows = self.records(kind)
            result = {"total_vulnerabilities": len(rows), "vulnerabilities_by_severity": self.grouped(rows, "severity", SEVERITIES),
                      "vulnerabilities_by_status": self.grouped(rows, "status", VULNERABILITY_STATUSES),
                      "critical_vulnerabilities": sum(row["severity"] == "Critical" for row in rows)}
        elif kind == "activity":
            rows = self.records(kind)
            actions = Counter(row["action"] for row in rows)
            result = {"total_user_activities": len(rows), "login_attempts": actions["LOGIN_SUCCESS"] + actions["LOGIN_FAILURE"],
                      "failed_login_attempts": actions["LOGIN_FAILURE"],
                      "most_performed_actions": [{"action": action, "count": count}
                                                 for action, count in sorted(actions.items(), key=lambda pair: (-pair[1], pair[0]))[:10]]}
        else:
            raise ValueError("Unknown report kind")
        return {"generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), **result}
