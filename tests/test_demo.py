"""Tests for the demo environment and the KEV alert wording."""

import asyncio
import json
from datetime import date

import pytest
from fastapi.testclient import TestClient

import app.demo.service as demo
import app.main as main
import app.persistence.database as database
import app.security as security
from app.governance.alerts import list_alerts
from app.persistence.history import ensure_history_schema, record_history_event
from app.persistence.repository import FindingRepository
from app.persistence.schema import initialize_database

UI_ORIGIN = {"Origin": "http://localhost:5173"}
TODAY = date(2026, 10, 17)

# Real CISA KEV listing dates for the demo CVEs that have decisions.
CATALOG = {
    "by_cve": {
        "CVE-2023-4966": {"dateAdded": "2023-10-18"},
        "CVE-2023-46604": {"dateAdded": "2023-11-02"},
        "CVE-2021-34527": {"dateAdded": "2021-11-03"},
    }
}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "demo.db")
    initialize_database()
    ensure_history_schema()
    monkeypatch.setattr(security, "_rate_limiter", security._RateLimiter())

    async def catalog():
        return CATALOG

    async def no_refresh():
        return {}

    monkeypatch.setattr(demo, "fetch_kev_catalog", catalog)
    monkeypatch.setattr(main, "refresh_all", no_refresh)
    return TestClient(main.app, raise_server_exceptions=False)


def load():
    return asyncio.run(demo.load_demo(today=TODAY))


def decision_evidence(finding_id):
    with database.get_connection() as connection:
        row = connection.execute(
            "SELECT metadata FROM prioritization_history "
            "WHERE finding_id = ? AND event_type = 'risk_decision'",
            (finding_id,),
        ).fetchone()
    return json.loads(row["metadata"])["evidence"]


def test_demo_loads_fictional_context_and_no_threat_values(client):
    result = load()

    assert result["findings"] == len(demo.FINDINGS)
    assert result["decisions"] == 5
    repository = FindingRepository()
    findings = [f for f in repository.list_all() if f.finding_id.startswith("DEMO-")]
    assert len(findings) == len(demo.FINDINGS)

    for finding in findings:
        # Threat intelligence is never written by the demo; the refresh fetches it.
        assert finding.threat.epss_score is None
        assert finding.threat.kev_listed is None
        if finding.vulnerability.cve_id:
            assert finding.vulnerability.cvss_score is None

    portal = repository.get_canonical("DEMO-001")
    assert portal.asset.internet_facing is True
    assert portal.asset.criticality == "critical"
    # dev-sandbox is deliberately absent from the inventory.
    assert repository.get_canonical("DEMO-014").asset.internet_facing is None


def test_kev_status_at_decision_comes_from_listing_date(client):
    load()

    # Accepted 2023-09-15, listed 2023-10-18: not yet listed when decided.
    assert decision_evidence("DEMO-003")["kev_listed"] is False
    # Accepted 2024-02-01, listed 2021-11-03: already listed when decided.
    assert decision_evidence("DEMO-011")["kev_listed"] is True
    # Not in the catalogue at all.
    assert decision_evidence("DEMO-019")["kev_listed"] is False


def test_expired_decisions_are_flagged_on_load(client):
    result = load()
    # PrintNightmare (expired 2025-06-30) and curl (expired 2024-12-31).
    assert result["decisions_flagged"] == 2


def test_loading_twice_changes_nothing(client):
    load()
    again = load()
    assert again["findings"] == 0
    assert again["decisions"] == 0


def test_demo_api_load_and_remove(client):
    response = client.post("/api/demo/load", headers=UI_ORIGIN)
    assert response.status_code == 200, response.text
    assert client.get("/api/findings").json()["count"] == len(demo.FINDINGS)

    response = client.delete("/api/demo", headers=UI_ORIGIN)
    assert response.json()["removed_findings"] == len(demo.FINDINGS)
    assert client.get("/api/findings").json()["count"] == 0
    assert client.get("/api/assets").json()["count"] == 0


def test_first_kev_check_is_not_called_a_new_listing(client):
    FindingRepository().save(main.CanonicalFinding(finding_id="F", title="x"))
    record_history_event(
        finding_id="F",
        event_type="intelligence_refresh",
        previous_priority="MEDIUM",
        new_priority="HIGH",
        metadata={"changed_evidence": {"kev_listed": {"from": None, "to": True}}},
    )
    record_history_event(
        finding_id="F",
        event_type="intelligence_refresh",
        previous_priority="MEDIUM",
        new_priority="HIGH",
        metadata={"changed_evidence": {"kev_listed": {"from": False, "to": True}}},
    )
    alerts = list_alerts()["alerts"]
    assert [alert["type"] for alert in alerts] == ["newly_exploited", "kev_confirmed"]
