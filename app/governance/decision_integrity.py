"""
Decision integrity: keeping analyst risk decisions valid over time.

An analyst accepts or defers a risk on the evidence available at that
moment. When the evidence later changes materially - the CVE is added to
CISA KEV, or ASTRA's priority rises to HIGH - or the acceptance passes its
expiry date, the decision no longer reflects the risk it was made on. ASTRA does
not overturn the decision (the analyst stays in the loop); it marks the
decision stale, flags the finding for review, and records why.

Each decision stores an evidence snapshot (priority, score, KEV, EPSS)
in its history metadata. Decisions saved before snapshots existed fall
back to the priority recorded with the decision.
"""

import json
from datetime import date, datetime, timezone

from app.persistence.database import get_connection
from app.persistence.history import ensure_history_schema, record_history_event

ACTIVE_DECISIONS = ("accepted", "deferred")
PRIORITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}

REASON_TEXT = {
    "expired": "the risk acceptance has expired",
    "newly_kev_listed": "the CVE is now listed in CISA KEV",
    "priority_increased": "ASTRA priority has risen to HIGH",
}


def evidence_snapshot(finding) -> dict:
    """The evidence a decision is made on."""
    assessment = finding.assessment
    return {
        "priority": assessment.priority.value if assessment.priority else None,
        "astra_score": assessment.astra_score,
        "kev_listed": finding.threat.kev_listed,
        "epss_score": finding.threat.epss_score,
        "model_version": assessment.model_version,
    }


def record_risk_decision(
    finding,
    decision: str,
    reason: str,
    expiry_date: str | None = None,
    evidence: dict | None = None,
    decided_at: str | None = None,
    source: str = "analyst",
) -> dict:
    """
    Store an accepted/deferred/cleared decision with the evidence it rests on.

    `evidence` defaults to the finding's current evidence. Imported decisions
    pass the evidence that was true on `decided_at` instead (for example, KEV
    status derived from the KEV listing date) and leave unknowns as None.
    """
    ensure_history_schema()
    now = datetime.now(timezone.utc).isoformat()
    snapshot = evidence if evidence is not None else evidence_snapshot(finding)
    priority = finding.assessment.priority.value if finding.assessment.priority else None

    with get_connection() as connection:
        cursor = connection.execute(
            """
            INSERT INTO risk_acceptances
                (finding_id, decision, reason, expiry_date, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (finding.finding_id, decision, reason, expiry_date, decided_at or now, now),
        )
        row = connection.execute(
            "SELECT * FROM risk_acceptances WHERE id = ?", (cursor.lastrowid,)
        ).fetchone()

    record_history_event(
        finding_id=finding.finding_id,
        event_type="risk_decision",
        previous_score=finding.assessment.astra_score,
        new_score=finding.assessment.astra_score,
        previous_priority=priority,
        new_priority=snapshot.get("priority", priority),
        decision=decision,
        reason=reason,
        metadata={"expiry_date": expiry_date, "evidence": snapshot, "source": source},
    )
    return dict(row)


def _parse_date(value) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def staleness_reasons(snapshot: dict, current: dict, expiry_date, today: date) -> list[str]:
    """Why a decision made on `snapshot` no longer holds for `current`."""
    reasons = []

    expiry = _parse_date(expiry_date)
    if expiry is not None and expiry < today:
        reasons.append("expired")

    if current.get("kev_listed") is True and snapshot.get("kev_listed") is False:
        reasons.append("newly_kev_listed")

    # Only a rise to HIGH re-opens a decision. Evaluated on 130,050 deferred
    # CVEs (research/results/decision_integrity_T0-2024-01-01.md, part C):
    # any tier rise flagged ~965 decisions a month at 1.2x the base rate,
    # mostly EPSS drift and model changes; a rise to HIGH cut that ~5x and
    # tripled precision while still warning months before CISA listings.
    before = PRIORITY_RANK.get(snapshot.get("priority"))
    after = PRIORITY_RANK.get(current.get("priority"))
    if (
        before is not None
        and after == PRIORITY_RANK["HIGH"]
        and before < PRIORITY_RANK["HIGH"]
    ):
        reasons.append("priority_increased")

    return reasons


def _latest_decision(connection, finding_id: str):
    return connection.execute(
        """
        SELECT * FROM risk_acceptances
        WHERE finding_id = ?
        ORDER BY id DESC LIMIT 1
        """,
        (finding_id,),
    ).fetchone()


def _decision_snapshot(connection, decision) -> dict:
    """Evidence snapshot saved with the decision, or the priority it recorded."""
    # Each decision is saved together with one 'risk_decision' history event,
    # so the latest event belongs to the latest decision.
    row = connection.execute(
        """
        SELECT new_priority, metadata FROM prioritization_history
        WHERE finding_id = ? AND event_type = 'risk_decision'
        ORDER BY id DESC LIMIT 1
        """,
        (decision["finding_id"],),
    ).fetchone()
    if row is None:
        return {}

    try:
        metadata = json.loads(row["metadata"] or "{}")
    except ValueError:
        metadata = {}

    snapshot = metadata.get("evidence")
    if isinstance(snapshot, dict):
        return snapshot
    return {"priority": row["new_priority"]}


def _already_flagged(connection, decision_id: int) -> bool:
    # Read in Python rather than with json_extract(), which is SQLite-only.
    rows = connection.execute(
        """
        SELECT metadata FROM prioritization_history
        WHERE event_type = 'decision_invalidated'
        """
    ).fetchall()
    for row in rows:
        try:
            if json.loads(row["metadata"] or "{}").get("decision_id") == decision_id:
                return True
        except (TypeError, ValueError):
            continue
    return False


def decision_status(finding, today: date | None = None) -> dict | None:
    """
    Integrity status of the finding's current risk decision, or None when
    there is no active (accepted or deferred) decision.
    """
    if not finding.is_active:
        # A remediated or false-positive finding has no risk left to accept.
        return None

    ensure_history_schema()
    today = today or datetime.now(timezone.utc).date()

    with get_connection() as connection:
        decision = _latest_decision(connection, finding.finding_id)
        if decision is None or decision["decision"] not in ACTIVE_DECISIONS:
            return None

        snapshot = _decision_snapshot(connection, decision)
        current = evidence_snapshot(finding)
        reasons = staleness_reasons(snapshot, current, decision["expiry_date"], today)

        return {
            "finding_id": finding.finding_id,
            "title": finding.title,
            "cve_id": finding.vulnerability.cve_id,
            "decision_id": decision["id"],
            "decision": decision["decision"],
            "decision_reason": decision["reason"],
            "decided_at": decision["created_at"],
            "expiry_date": decision["expiry_date"],
            "status": "stale" if reasons else "valid",
            "reasons": reasons,
            "explanation": [REASON_TEXT[reason] for reason in reasons],
            "evidence_at_decision": snapshot,
            "evidence_now": current,
        }


def review_decisions(repository, today: date | None = None) -> dict:
    """
    Check every active decision; flag newly stale ones for analyst review.

    Each stale decision is recorded once in the prioritisation history, so
    repeated sweeps do not duplicate events. A new decision by the analyst
    replaces the stale one.
    """
    result = {"active": 0, "stale": 0, "newly_flagged": 0, "decisions": []}

    for finding in repository.list_all():
        status = decision_status(finding, today=today)
        if status is None:
            continue

        result["active"] += 1
        result["decisions"].append(status)
        if status["status"] != "stale":
            continue

        result["stale"] += 1
        with get_connection() as connection:
            if _already_flagged(connection, status["decision_id"]):
                continue

        finding.requires_review = True
        repository.save(finding)

        priority = status["evidence_now"]["priority"]
        record_history_event(
            finding_id=finding.finding_id,
            event_type="decision_invalidated",
            previous_score=status["evidence_at_decision"].get("astra_score"),
            new_score=status["evidence_now"]["astra_score"],
            previous_priority=status["evidence_at_decision"].get("priority"),
            new_priority=priority,
            decision=status["decision"],
            reason="Risk decision needs re-review: " + "; ".join(status["explanation"]),
            metadata={
                "decision_id": status["decision_id"],
                "reasons": status["reasons"],
                "evidence_at_decision": status["evidence_at_decision"],
                "evidence_now": status["evidence_now"],
            },
        )
        result["newly_flagged"] += 1

    return result
