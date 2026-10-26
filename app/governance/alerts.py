"""
Alerts: the changes an analyst must not miss.

ASTRA records every automatic change in the prioritisation history. This
module selects the ones that need attention and phrases them for the UI:

- newly_exploited  a refresh found the CVE newly listed in CISA KEV
- kev_confirmed    the first successful KEV check found the CVE listed
                   (it was unknown before, so it is not called "new")
- priority_raised  a refresh raised the ASTRA priority
- decision_stale   an accepted/deferred decision no longer matches the evidence

Priority decreases and unchanged re-scores are not alerts. Alerts are
derived from the history, so they need no separate storage; the client
remembers which alert IDs it has already shown.
"""

import json

from app.auth import workspaces
from app.persistence.database import get_connection
from app.persistence.history import ensure_history_schema

PRIORITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
MAX_LIMIT = 100


def _metadata(raw) -> dict:
    try:
        value = json.loads(raw or "{}")
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _alert_for(row) -> dict | None:
    metadata = _metadata(row["metadata"])
    previous, new = row["previous_priority"], row["new_priority"]
    raised = PRIORITY_RANK.get(new, 0) > PRIORITY_RANK.get(previous, 0) and previous is not None
    label = row["cve_id"] or row["title"] or row["finding_id"]

    if row["event_type"] == "intelligence_refresh":
        kev = metadata.get("changed_evidence", {}).get("kev_listed", {})
        if kev.get("to") is True and kev.get("from") is None:
            return {
                "type": "kev_confirmed",
                "severity": "critical",
                "title": f"{label} is listed in CISA KEV",
                "message": f"First successful KEV check. Priority {previous or 'unknown'} → {new or 'unknown'}.",
                "target": "finding",
            }
        if kev.get("to") is True:
            return {
                "type": "newly_exploited",
                "severity": "critical",
                "title": f"{label} is now known-exploited",
                "message": f"Added to CISA KEV. Priority {previous or 'unknown'} → {new or 'unknown'}.",
                "target": "finding",
            }
        if raised:
            return {
                "type": "priority_raised",
                "severity": "warning",
                "title": f"{label}: priority raised to {new}",
                "message": row["reason"] or f"Priority {previous} → {new}.",
                "target": "finding",
            }
        return None

    if row["event_type"] == "decision_invalidated":
        reasons = metadata.get("reasons") or []
        detail = (row["reason"] or "").replace("Risk decision needs re-review: ", "")
        return {
            "type": "decision_stale",
            "severity": "critical" if "newly_kev_listed" in reasons else "warning",
            "title": f"{label}: your {row['decision'] or 'risk'} decision needs re-review",
            "message": (detail[:1].upper() + detail[1:])
            or "The evidence has changed since the decision.",
            "target": "decision-center",
        }

    return None


def list_alerts(limit: int = 30) -> dict:
    """Most recent alerts first, plus the newest history ID for read tracking."""
    ensure_history_schema()
    limit = max(1, min(limit, MAX_LIMIT))

    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT h.id, h.finding_id, h.event_type, h.previous_priority,
                   h.new_priority, h.decision, h.reason, h.metadata, h.created_at,
                   f.title, f.cve_id, f.raw_fields
            FROM prioritization_history h
            LEFT JOIN findings f ON f.finding_id = h.finding_id
            WHERE h.event_type IN ('intelligence_refresh', 'decision_invalidated')
              AND COALESCE(f.status, 'open') IN ('open', 'in_progress')
            ORDER BY h.id DESC
            LIMIT ?
            """,
            # Some refresh events are not alerts; read extra to fill the page.
            (limit * 4,),
        ).fetchall()

    alerts = []
    for row in rows:
        # Alerts about another workspace's findings are not shown.
        if not workspaces.allows_raw_fields(row["raw_fields"]):
            continue
        alert = _alert_for(row)
        if alert is None:
            continue
        alerts.append({
            "id": row["id"],
            "finding_id": row["finding_id"],
            "created_at": row["created_at"],
            **alert,
        })
        if len(alerts) == limit:
            break

    return {"alerts": alerts, "latest_id": alerts[0]["id"] if alerts else 0}
