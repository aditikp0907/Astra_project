"""Tests for VAPT field normalisation and validation."""

from app.domain.errors.models import AstraErrorCode
from app.intelligence.ingestion.normalizer import normalize_fields
from app.intelligence.ingestion.validator import validate_finding
from app.intelligence.models.vapt_finding import VAPTFinding


def test_scanner_columns_are_normalised():
    result = normalize_fields(
        {
            "CVE": "CVE-2024-3094",
            "Hostname": "server-01",
            "IP Address": "10.10.10.20",
            "Severity": "Critical",
            "CVSS": "10.0",
            "Port": "22",
            "Protocol": "TCP",
        }
    )

    assert result.cve_id == "CVE-2024-3094"
    assert result.hostname == "server-01"
    assert result.asset_ip == "10.10.10.20"
    assert result.cvss_score == 10.0
    assert result.port == 22


def test_out_of_range_values_are_rejected_and_flagged():
    result = validate_finding(
        VAPTFinding(cve_id="CVE-2024-1234", cvss_score=15.0, port=99999)
    )

    assert result["valid"] is False
    assert result["requires_review"] is True
    assert [error["code"] for error in result["errors"][:2]] == [
        AstraErrorCode.VALIDATION_ERROR.value,
        AstraErrorCode.VALIDATION_ERROR.value,
    ]
    assert any(
        warning["code"] == AstraErrorCode.MISSING_DATA.value
        for warning in result["warnings"]
    )
