"""Persistence tests: schema migration and assessment round-trip."""

import sqlite3

import pytest

import app.persistence.database as database
from app.domain.models.canonical_finding import (
    AssetContext,
    CanonicalFinding,
    ThreatContext,
    VulnerabilityContext,
)
from app.persistence.repository import FindingRepository
from app.persistence.schema import FINDINGS_ADDED_COLUMNS, initialize_database
from app.reasoning.engine import MODEL_VERSION, calculate_priority


@pytest.fixture
def temp_db(tmp_path, monkeypatch):
    path = tmp_path / "astra_test.db"
    monkeypatch.setattr(database, "DATABASE_PATH", path)
    return path


def columns(path):
    with sqlite3.connect(path) as connection:
        return {row[1] for row in connection.execute("PRAGMA table_info(findings)")}


def test_initialize_is_idempotent(temp_db):
    initialize_database()
    initialize_database()
    assert set(FINDINGS_ADDED_COLUMNS) <= columns(temp_db)


def test_old_database_gains_new_columns(temp_db):
    initialize_database()

    with sqlite3.connect(temp_db) as connection:
        # An old database has neither the columns nor the index on them.
        connection.execute("DROP INDEX idx_findings_status")
        for column in FINDINGS_ADDED_COLUMNS:
            connection.execute(f"ALTER TABLE findings DROP COLUMN {column}")

    assert not set(FINDINGS_ADDED_COLUMNS) & columns(temp_db)

    initialize_database()

    assert set(FINDINGS_ADDED_COLUMNS) <= columns(temp_db)


def test_assessment_factors_round_trip(temp_db):
    initialize_database()

    finding = CanonicalFinding(
        finding_id="ROUND-TRIP",
        title="Round trip",
        vulnerability=VulnerabilityContext(cve_id="CVE-2021-44228", cvss_score=10.0),
        threat=ThreatContext(epss_score=0.97, kev_listed=True),
        asset=AssetContext(asset_name="api", internet_facing=True, criticality="high"),
    )
    finding.assessment = calculate_priority(finding)

    repository = FindingRepository()
    repository.save(finding)
    stored = repository.get_canonical("ROUND-TRIP")

    assert stored.assessment.model_version == MODEL_VERSION
    assert stored.assessment.astra_score == finding.assessment.astra_score
    assert stored.assessment.priority == finding.assessment.priority
    assert [f.model_dump() for f in stored.assessment.factors] == [
        f.model_dump() for f in finding.assessment.factors
    ]
    assert stored.vulnerability.cvss_score == 10.0
