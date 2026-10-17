"""Tests for decision integrity: stale analyst risk decisions are flagged."""

import sqlite3
from datetime import date, datetime, timezone

from fastapi.testclient import TestClient

import app.persistence.database as database
from app.governance.decision_integrity import (
    decision_status,
    staleness_reasons,
)
from app.main import app
from app.persistence.history import ensure_history_schema
from app.persistence.repository import FindingRepository
from tests.test_refresh import add_finding, run_refresh, sources  # noqa: F401

client = TestClient(app)


def decide(finding_id, decision="accepted", expiry_date=None):
    response = client.post(
        f"/api/decision-lab/acceptance/{finding_id}",
        json={
            "decision": decision,
            "reason": "Compensating control in place",
            "expiry_date": expiry_date,
        },
    )
    assert response.status_code == 200, response.text


def invalidation_events(finding_id):
    with sqlite3.connect(database.DATABASE_PATH) as connection:
        return connection.execute(
            "SELECT reason FROM prioritization_history "
            "WHERE finding_id = ? AND event_type = 'decision_invalidated'",
            (finding_id,),
        ).fetchall()


def governance():
    response = client.get("/api/governance/decisions")
    assert response.status_code == 200
    return response.json()


def test_kev_listing_invalidates_an_accepted_decision(sources):
    add_finding("F1")
    decide("F1")
    assert governance()["decisions"][0]["status"] == "valid"

    sources.kev = True
    result = run_refresh()

    assert result["decisions_flagged"] == 1
    status = governance()["decisions"][0]
    assert status["status"] == "stale"
    assert set(status["reasons"]) == {"newly_kev_listed", "priority_increased"}
    assert status["evidence_at_decision"]["kev_listed"] is False
    assert status["evidence_now"]["kev_listed"] is True

    assert FindingRepository().get_canonical("F1").requires_review is True
    events = invalidation_events("F1")
    assert len(events) == 1
    assert "now listed in CISA KEV" in events[0][0]


def test_stale_decision_is_flagged_only_once(sources):
    add_finding("F1")
    decide("F1")
    sources.kev = True
    run_refresh()
    second = run_refresh()

    assert second["stale_decisions"] == 1
    assert second["decisions_flagged"] == 0
    assert len(invalidation_events("F1")) == 1


def test_new_decision_replaces_a_stale_one(sources):
    add_finding("F1")
    decide("F1")
    sources.kev = True
    run_refresh()

    decide("F1", decision="deferred")
    assert governance()["decisions"][0]["status"] == "valid"


def test_expired_acceptance_is_stale(sources):
    add_finding("F1")
    decide("F1", expiry_date="2099-01-31")
    # Time passes: the acceptance reaches its expiry date.
    with sqlite3.connect(database.DATABASE_PATH) as connection:
        connection.execute("UPDATE risk_acceptances SET expiry_date = '2020-01-31'")

    status = governance()["decisions"][0]
    assert status["status"] == "stale"
    assert status["reasons"] == ["expired"]

    response = client.post("/api/governance/decisions/review")
    assert response.json()["newly_flagged"] == 1


def test_cleared_decisions_are_not_tracked(sources):
    add_finding("F1")
    decide("F1", decision="cleared")
    assert governance()["count"] == 0
    assert decision_status(FindingRepository().get_canonical("F1")) is None


def test_decision_without_snapshot_compares_recorded_priority(sources):
    """Decisions saved before snapshots existed: priority only, KEV unknown."""
    add_finding("F1")
    ensure_history_schema()
    now = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(database.DATABASE_PATH) as connection:
        connection.execute(
            "INSERT INTO risk_acceptances "
            "(finding_id, decision, reason, expiry_date, created_at, updated_at) "
            "VALUES ('F1', 'accepted', 'legacy', NULL, ?, ?)",
            (now, now),
        )
        connection.execute(
            "INSERT INTO prioritization_history "
            "(finding_id, event_type, new_priority, metadata, created_at) "
            "VALUES ('F1', 'risk_decision', 'LOW', '{}', ?)",
            (now,),
        )

    sources.kev = True
    run_refresh()

    status = governance()["decisions"][0]
    assert status["reasons"] == ["priority_increased"]


def test_past_or_malformed_expiry_is_rejected(sources):
    add_finding("F1")
    for expiry in ("2020-01-31", "next week"):
        response = client.post(
            "/api/decision-lab/acceptance/F1",
            json={"decision": "accepted", "reason": "x", "expiry_date": expiry},
        )
        assert response.status_code == 422
        assert response.json()["detail"]["code"] == "invalid_expiry"


def test_staleness_rules():
    today = date(2026, 6, 1)
    snapshot = {"priority": "MEDIUM", "kev_listed": None}

    # Unknown KEV status at decision time is not treated as "not listed".
    assert staleness_reasons(snapshot, {"priority": "MEDIUM", "kev_listed": True}, None, today) == []
    # A lower priority does not invalidate a decision.
    assert staleness_reasons(snapshot, {"priority": "LOW"}, None, today) == []
    # Unreadable or future expiry dates are ignored; past ones expire.
    assert staleness_reasons(snapshot, {"priority": "MEDIUM"}, "soon", today) == []
    assert staleness_reasons(snapshot, {"priority": "MEDIUM"}, "2026-06-02", today) == []
    assert staleness_reasons(snapshot, {"priority": "MEDIUM"}, "2026-05-31", today) == ["expired"]


def test_only_a_rise_to_high_reopens_a_decision():
    """LOW -> MEDIUM is mostly EPSS drift (research RQ6 part C); not a flag."""
    today = date(2026, 6, 1)
    assert staleness_reasons({"priority": "LOW"}, {"priority": "MEDIUM"}, None, today) == []
    assert staleness_reasons({"priority": "LOW"}, {"priority": "HIGH"}, None, today) == [
        "priority_increased"
    ]
    assert staleness_reasons({"priority": "MEDIUM"}, {"priority": "HIGH"}, None, today) == [
        "priority_increased"
    ]
