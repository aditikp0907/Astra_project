"""
Tests for the end-to-end flow fixes:

- saving a finding keeps its remediation actions, SLA and attack paths
- exploited-in-the-wild evidence survives persistence
- the analyst's own priority is recorded beside ASTRA's
- the finding lifecycle (open, in progress, remediated, false positive)
- the asset inventory applies context to findings and re-scores them
"""

import sqlite3

import pytest
from fastapi.testclient import TestClient

import app.main as main
import app.persistence.database as database
import app.security as security
from app.domain.models.canonical_finding import (
    AssetContext,
    CanonicalFinding,
    ThreatContext,
    VulnerabilityContext,
)
from app.domain.models.enums import FindingStatus
from app.governance.decision_integrity import record_risk_decision
from app.persistence.history import ensure_history_schema
from app.persistence.repository import FindingRepository
from app.persistence.schema import initialize_database
from app.reasoning.engine import calculate_priority

UI_ORIGIN = {"Origin": "http://localhost:5173"}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "flow.db")
    initialize_database()
    ensure_history_schema()
    monkeypatch.setattr(security, "_rate_limiter", security._RateLimiter())
    return TestClient(main.app, raise_server_exceptions=False)


def store(finding_id="F-1", asset_name="web-01", **threat):
    finding = CanonicalFinding(
        finding_id=finding_id,
        title="Test finding",
        vulnerability=VulnerabilityContext(cve_id="CVE-2023-0001", cvss_score=7.5),
        threat=ThreatContext(epss_score=0.02, kev_listed=False, **threat),
        asset=AssetContext(asset_name=asset_name),
    )
    finding.assessment = calculate_priority(finding)
    FindingRepository().save(finding)
    return finding


def history(finding_id, event_type):
    with sqlite3.connect(database.DATABASE_PATH) as connection:
        connection.row_factory = sqlite3.Row
        return connection.execute(
            "SELECT * FROM prioritization_history "
            "WHERE finding_id = ? AND event_type = ? ORDER BY id",
            (finding_id, event_type),
        ).fetchall()


# ---------------------------------------------------------------- persistence

def test_resaving_a_finding_keeps_its_remediation_work(client):
    store()
    repository = FindingRepository()
    repository.create_remediation_action(finding_id="F-1", action_title="Patch")
    repository.create_or_update_sla(finding_id="F-1", priority="HIGH", sla_days=7)
    repository.create_attack_path(
        finding_id="F-1", path_name="Initial access", relationship="leads_to"
    )

    # Every refresh, re-assessment and decision check re-saves the finding.
    repository.save(repository.get_canonical("F-1"))

    assert len(repository.list_remediation_actions("F-1")) == 1
    assert repository.get_sla("F-1") is not None
    assert len(repository.list_attack_paths("F-1")) == 1


def test_exploited_in_the_wild_survives_persistence(client):
    store(exploited_in_wild=True)
    reloaded = FindingRepository().get_canonical("F-1")

    assert reloaded.threat.exploited_in_wild is True
    # Re-scoring the stored finding keeps the exploitation floor.
    assert calculate_priority(reloaded).priority.value == "HIGH"


def test_assess_without_an_id_does_not_overwrite(client):
    body = {"title": "No ID", "vulnerability": {"cvss_score": 5.0}}
    first = client.post("/api/assess", json=body, headers=UI_ORIGIN).json()
    second = client.post("/api/assess", json=body, headers=UI_ORIGIN).json()

    assert first["finding"]["finding_id"] != second["finding"]["finding_id"]
    assert client.get("/api/findings").json()["count"] == 2


# ------------------------------------------------------------- analyst review

def test_changing_priority_requires_the_new_priority(client):
    store()
    response = client.post(
        "/api/findings/F-1/review",
        json={"decision": "modify", "notes": "Payment system"},
        headers=UI_ORIGIN,
    )
    assert response.status_code == 422
    assert response.json()["detail"]["code"] == "priority_required"


def test_analyst_priority_is_stored_beside_astra_priority(client):
    original = store()
    response = client.post(
        "/api/findings/F-1/review",
        json={"decision": "modify", "notes": "Payment system", "priority": "HIGH"},
        headers=UI_ORIGIN,
    )
    assert response.status_code == 200
    finding = response.json()["finding"]

    assert finding["analyst_review"]["priority"] == "HIGH"
    # ASTRA's own assessment is never overwritten.
    assert finding["assessment"]["priority"] == original.assessment.priority.value

    [event] = history("F-1", "analyst_review")
    assert event["decision"] == "modify"
    assert event["new_priority"] == "HIGH"


def test_rejecting_a_finding_closes_it_as_false_positive(client):
    store()
    response = client.post(
        "/api/findings/F-1/review",
        json={"decision": "reject", "notes": "Version not affected"},
        headers=UI_ORIGIN,
    )
    assert response.json()["finding"]["status"] == "false_positive"

    # Accepting it later reopens it.
    response = client.post(
        "/api/findings/F-1/review", json={"decision": "accept"}, headers=UI_ORIGIN
    )
    assert response.json()["finding"]["status"] == "open"


# ------------------------------------------------------------------ lifecycle

def test_status_change_is_recorded(client):
    store()
    response = client.patch(
        "/api/findings/F-1/status",
        json={"status": "remediated", "note": "Patched in change CHG-42"},
        headers=UI_ORIGIN,
    )
    assert response.status_code == 200
    assert response.json()["finding"]["status"] == "remediated"

    [event] = history("F-1", "status_change")
    assert event["decision"] == "remediated"


def test_unknown_status_is_rejected(client):
    store()
    response = client.patch(
        "/api/findings/F-1/status", json={"status": "deleted"}, headers=UI_ORIGIN
    )
    assert response.status_code == 422


def test_closed_findings_have_no_live_risk_decision(client):
    finding = store()
    record_risk_decision(finding, decision="accepted", reason="Compensating control")
    assert client.get("/api/governance/decisions").json()["count"] == 1

    FindingRepository().set_status("F-1", FindingStatus.REMEDIATED)
    assert client.get("/api/governance/decisions").json()["count"] == 0


# ------------------------------------------------------------ asset inventory

def test_asset_context_rescores_every_finding_on_the_asset(client):
    store("F-1", asset_name="web-01")
    store("F-2", asset_name="WEB-01")      # same asset, different case
    store("F-3", asset_name="db-01")
    before = FindingRepository().get_canonical("F-1").assessment.astra_score

    response = client.put(
        "/api/assets/web-01",
        json={"asset_name": "web-01", "internet_facing": True, "criticality": "critical"},
        headers=UI_ORIGIN,
    )
    assert response.status_code == 200, response.text
    result = response.json()

    assert {item["finding_id"] for item in result["rescored"]} == {"F-1", "F-2"}
    after = FindingRepository().get_canonical("F-1")
    assert after.asset.internet_facing is True
    assert after.asset.criticality == "critical"
    assert after.assessment.astra_score > before
    assert history("F-1", "context_change")
    # Other assets are untouched.
    assert FindingRepository().get_canonical("F-3").asset.criticality is None


def test_unknown_inventory_values_keep_known_finding_values(client):
    finding = store()
    finding.asset.criticality = "high"
    FindingRepository().save(finding)

    client.put(
        "/api/assets/web-01",
        json={"internet_facing": False, "criticality": None},
        headers=UI_ORIGIN,
    )
    assert FindingRepository().get_canonical("F-1").asset.criticality == "high"


def test_new_findings_inherit_inventory_context(client, monkeypatch):
    client.put(
        "/api/assets/payments",
        json={"internet_facing": True, "data_sensitivity": "critical"},
        headers=UI_ORIGIN,
    )

    async def no_enrichment(finding):
        return finding, []

    import app.intelligence.pipeline.service as pipeline
    monkeypatch.setattr(pipeline, "enrich_canonical_finding", no_enrichment)

    response = client.post(
        "/api/assess",
        json={"finding_id": "NEW", "asset": {"asset_name": "Payments"}},
        headers=UI_ORIGIN,
    )
    asset = response.json()["finding"]["asset"]
    assert asset["internet_facing"] is True
    assert asset["data_sensitivity"] == "critical"


def test_invalid_asset_level_is_rejected(client):
    response = client.put(
        "/api/assets/web-01", json={"criticality": "extreme"}, headers=UI_ORIGIN
    )
    assert response.status_code == 422


def test_raising_context_flags_accepted_risk_for_review(client):
    finding = store()
    record_risk_decision(finding, decision="accepted", reason="Internal only")

    client.put(
        "/api/assets/web-01",
        json={"internet_facing": True, "criticality": "critical", "data_sensitivity": "critical"},
        headers=UI_ORIGIN,
    )
    # CVSS 7.5, EPSS 0.02: MEDIUM with default context, HIGH once the asset
    # is known to be internet-facing and critical.
    assert finding.assessment.priority.value == "MEDIUM"
    assert FindingRepository().get_canonical("F-1").assessment.priority.value == "HIGH"

    decisions = client.get("/api/governance/decisions").json()
    assert decisions["stale"] == 1
    assert "priority_increased" in decisions["decisions"][0]["reasons"]


def test_assets_list_counts_only_open_findings(client):
    store("F-1")
    store("F-2")
    FindingRepository().set_status("F-2", FindingStatus.REMEDIATED)

    [asset] = client.get("/api/assets").json()["assets"]
    assert asset["finding_count"] == 2
    assert asset["open_count"] == 1


def test_health_reports_real_component_status(client):
    store()
    body = client.get("/api/health").json()
    assert body["status"] == "healthy"
    assert body["components"]["database"]["open_findings"] == 1
    assert body["components"]["scoring_model"]["version"]
