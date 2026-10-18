"""Tests for the automatic threat-intelligence refresh."""

import asyncio
import json

import pytest

import app.intelligence.enrichment.service as enrichment
import app.persistence.database as database
from app.domain.errors.models import AstraError, AstraErrorCode
from app.domain.models.canonical_finding import (
    AssetContext,
    CanonicalFinding,
    VulnerabilityContext,
)
from app.intelligence import refresh
from app.intelligence.pipeline.service import assess_canonical_finding
from app.persistence.repository import FindingRepository
from app.persistence.schema import initialize_database


class FakeSources:
    """Controllable stand-ins for NVD, EPSS and CISA KEV."""

    def __init__(self):
        self.kev = False
        self.epss = 0.02
        self.nvd_down = False

    async def get_cve(self, cve_id):
        if self.nvd_down:
            raise AstraError(
                code=AstraErrorCode.SOURCE_UNAVAILABLE,
                message="NVD unavailable",
                source="nvd",
            )
        return {"cve_id": cve_id, "cvss_score": 8.1, "cwe_ids": ["CWE-362"]}

    async def get_epss(self, cve_id):
        return {"cve_id": cve_id, "epss_score": self.epss}

    async def get_kev(self, cve_id):
        return {"cve_id": cve_id, "kev_listed": self.kev}


@pytest.fixture
def sources(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "refresh.db")
    initialize_database()

    fake = FakeSources()
    monkeypatch.setattr(enrichment, "get_cve", fake.get_cve)
    monkeypatch.setattr(enrichment, "get_epss", fake.get_epss)
    monkeypatch.setattr(enrichment, "get_kev", fake.get_kev)
    return fake


def add_finding(finding_id, cve_id="CVE-2024-6387"):
    finding = CanonicalFinding(
        finding_id=finding_id,
        title="OpenSSH regreSSHion",
        vulnerability=VulnerabilityContext(cve_id=cve_id),
        asset=AssetContext(asset_name="bastion", internet_facing=False, criticality="medium"),
    )
    asyncio.run(assess_canonical_finding(finding))


def run_refresh():
    return asyncio.run(refresh.refresh_all(delay_seconds=0))


def history(finding_id):
    with database.get_connection() as connection:
        rows = connection.execute(
            "SELECT event_type, new_priority, reason, metadata "
            "FROM prioritization_history WHERE finding_id = ?",
            (finding_id,),
        ).fetchall()
        return [
            (row["event_type"], row["new_priority"], row["reason"], row["metadata"])
            for row in rows
        ]


def test_new_kev_listing_raises_priority_and_is_recorded(sources):
    add_finding("F1")
    before = FindingRepository().get_canonical("F1").assessment
    assert before.priority.value != "HIGH"

    sources.kev = True
    result = run_refresh()

    after = FindingRepository().get_canonical("F1")
    assert result["changed"] == 1
    assert after.threat.kev_listed is True
    assert after.assessment.priority.value == "HIGH"

    events = history("F1")
    assert len(events) == 1
    event_type, new_priority, reason, metadata = events[0]
    assert event_type == "intelligence_refresh"
    assert new_priority == "HIGH"
    assert "newly listed in CISA KEV" in reason
    assert json.loads(metadata)["changed_evidence"]["kev_listed"] == {
        "from": False,
        "to": True,
    }


def test_unchanged_intelligence_records_nothing(sources):
    add_finding("F1")
    result = run_refresh()
    assert result["changed"] == 0
    assert history("F1") == []


def test_repeated_refreshes_do_not_duplicate_provenance(sources):
    add_finding("F1")
    run_refresh()
    run_refresh()

    sources_seen = [
        entry.source
        for entry in FindingRepository().get_canonical("F1").intelligence_provenance
    ]
    assert sorted(sources_seen) == ["CISA_KEV", "EPSS", "NVD"]


def test_source_outage_keeps_existing_evidence(sources):
    add_finding("F1")
    sources.nvd_down = True
    run_refresh()

    finding = FindingRepository().get_canonical("F1")
    assert finding.vulnerability.cvss_score == 8.1
    assert "NVD" in {entry.source for entry in finding.intelligence_provenance}


def test_findings_without_cve_are_skipped(sources):
    add_finding("NO-CVE", cve_id=None)
    result = run_refresh()
    assert result["skipped_no_cve"] == 1
    assert result["checked"] == 0


def test_status_reports_last_run(sources):
    add_finding("F1")
    run_refresh()
    status = refresh.refresh_status()
    assert status["running"] is False
    assert status["last_finished"] is not None
    assert status["last_result"]["checked"] == 1



def test_changes_made_during_a_refresh_are_kept(sources, monkeypatch):
    """The analyst keeps working while NVD, EPSS and KEV are queried."""
    from app.domain.models.enums import AnalystDecision, FindingStatus

    add_finding("RACE-1")
    add_finding("RACE-2")
    repository = FindingRepository()
    original_kev = sources.get_kev

    async def slow_kev(cve_id):
        # Mid-refresh: one finding is reviewed, the other remediated.
        repository.update_review("RACE-1", AnalystDecision.ACCEPT, "checked by analyst")
        repository.set_status("RACE-2", FindingStatus.REMEDIATED)
        sources.kev = True
        return await original_kev(cve_id)

    monkeypatch.setattr(enrichment, "get_kev", slow_kev)
    run_refresh()

    reviewed = repository.get_canonical("RACE-1")
    assert reviewed.analyst_review.decision == AnalystDecision.ACCEPT
    assert reviewed.analyst_review.notes == "checked by analyst"
    assert reviewed.threat.kev_listed is True

    closed = repository.get_canonical("RACE-2")
    assert closed.status == FindingStatus.REMEDIATED
