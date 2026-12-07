"""
Security Data Analytics for service 6 (Security Reports).
Author: Zeina Sleiman

The numbers are calculated from the records that the other services return through
their existing APIs (the same read path as the Sprint I reports). No table is read
directly, so the role checks of each source service still apply.
"""
from collections import Counter
from datetime import datetime, timedelta, timezone

from security_reports import INCIDENT_STATUSES, SEVERITIES, VULNERABILITY_STATUSES, ReportSourceError

OPEN_INCIDENT_STATUSES = ("Open", "Under Investigation", "Mitigated")
OPEN_VULNERABILITY_STATUSES = ("Open", "Under Investigation", "In Progress")
SOURCES = ("incidents", "vulnerabilities", "assets")


class AnalyticsParameterError(ValueError):
    pass


def bounded_int(arguments, name, low, high, default):
    """Read one optional integer query parameter and check its range."""
    values = arguments.getlist(name)
    if not values:
        return default
    if len(values) != 1 or not values[0].isdigit() or not low <= int(values[0]) <= high:
        raise AnalyticsParameterError(f"{name} must be one integer from {low} to {high}")
    return int(values[0])


def _time(row, key, source, required=True):
    value = row.get(key)
    if value is None and not required:
        return None
    try:
        if not isinstance(value, str):
            raise ValueError
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError
        return parsed.astimezone(timezone.utc)
    except ValueError as error:
        raise ReportSourceError(source, "Report source contains an invalid timestamp", 502) from error


def _mean_hours(pairs):
    hours = [(end - start).total_seconds() / 3600 for start, end in pairs if end >= start]
    return round(sum(hours) / len(hours), 2) if hours else None


def _grouped(rows, key, choices):
    counts = Counter(row[key] for row in rows)
    return {choice: counts[choice] for choice in choices}


def build_analytics(service, days, top, now=None):
    """Return trend and risk numbers for incidents and vulnerabilities."""
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(days=days) if days else None
    incidents, vulnerabilities, assets = [service.records(name) for name in SOURCES]

    def in_window(rows, source):
        dated = [(row, _time(row, "created_at", source)) for row in rows]
        return [(row, created) for row, created in dated if start is None or created >= start]

    incident_rows = in_window(incidents, "incidents")
    vulnerability_rows = in_window(vulnerabilities, "vulnerabilities")
    open_incidents = [row for row, _ in incident_rows if row["status"] in OPEN_INCIDENT_STATUSES]
    open_vulnerabilities = [(row, created) for row, created in vulnerability_rows
                            if row["status"] in OPEN_VULNERABILITY_STATUSES]

    per_day = Counter(created.date().isoformat() for _, created in incident_rows)
    scores = [row["cvss_score"] for row, _ in open_vulnerabilities
              if type(row.get("cvss_score")) in (int, float)]

    names = {row["id"]: row.get("name") for row in assets}
    affected = Counter()
    detail = {}
    for row in open_incidents:
        affected[row.get("asset_id")] += 1
        detail.setdefault(row.get("asset_id"), [0, 0])[0] += 1
    for row, _ in open_vulnerabilities:
        affected[row.get("asset_id")] += 1
        detail.setdefault(row.get("asset_id"), [0, 0])[1] += 1
    affected.pop(None, None)
    ranked = sorted(affected.items(), key=lambda pair: (-pair[1], pair[0]))[:top]

    return {
        "generated_at": now.isoformat().replace("+00:00", "Z"),
        "window_days": days,
        "incidents": {
            "total": len(incident_rows),
            "by_severity": _grouped([row for row, _ in incident_rows], "severity", SEVERITIES),
            "by_status": _grouped([row for row, _ in incident_rows], "status", INCIDENT_STATUSES),
            "created_per_day": [{"date": day, "count": per_day[day]} for day in sorted(per_day)],
            "open": len(open_incidents),
            "open_critical": sum(row["severity"] == "Critical" for row in open_incidents),
            "unassigned_open": sum(row.get("assigned_analyst_id") is None for row in open_incidents),
            "mean_hours_to_resolve": _mean_hours(
                (created, _time(row, "resolved_at", "incidents"))
                for row, created in incident_rows if row.get("resolved_at") is not None),
        },
        "vulnerabilities": {
            "total": len(vulnerability_rows),
            "by_severity": _grouped([row for row, _ in vulnerability_rows], "severity", SEVERITIES),
            "by_status": _grouped([row for row, _ in vulnerability_rows], "status", VULNERABILITY_STATUSES),
            "open": len(open_vulnerabilities),
            "open_by_severity": _grouped([row for row, _ in open_vulnerabilities], "severity", SEVERITIES),
            "average_cvss_of_open": round(sum(scores) / len(scores), 2) if scores else None,
            "oldest_open_age_days": max(((now - created).days for _, created in open_vulnerabilities), default=None),
            "mean_hours_to_remediate": _mean_hours(
                (created, _time(row, "resolved_at", "vulnerabilities"))
                for row, created in vulnerability_rows if row.get("resolved_at") is not None),
        },
        "top_affected_assets": [
            {"asset_id": asset_id, "asset_name": names.get(asset_id), "open_incidents": detail[asset_id][0],
             "open_vulnerabilities": detail[asset_id][1], "open_items": count}
            for asset_id, count in ranked],
    }
