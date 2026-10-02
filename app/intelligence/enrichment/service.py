from datetime import datetime, timezone
from typing import Any

from app.domain.models.canonical_finding import CanonicalFinding
from app.domain.models.provenance import IntelligenceProvenance


def _add_provenance(
    finding: CanonicalFinding,
    *,
    source: str,
    fields: list[str],
    source_record_id: str | None = None,
    source_url: str | None = None,
    source_version: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    finding.intelligence_provenance.append(
        IntelligenceProvenance(
            source=source,
            source_record_id=source_record_id,
            source_url=source_url,
            source_version=source_version,
            retrieved_at=datetime.now(timezone.utc),
            fields=fields,
            metadata=metadata or {},
        )
    )


def enrich_canonical_finding(
    finding: CanonicalFinding,
    *,
    cve_data: dict[str, Any] | None = None,
    epss_data: dict[str, Any] | None = None,
    kev_data: dict[str, Any] | None = None,
) -> CanonicalFinding:
    """
    Apply external intelligence to a canonical finding.

    Missing source data remains unknown.
    Every successfully applied source records provenance.
    """

    cve_data = cve_data or {}
    epss_data = epss_data or {}
    kev_data = kev_data or {}

    # -------------------------
    # NVD / CVE intelligence
    # -------------------------

    cve_fields: list[str] = []

    if cve_data.get("cwe_ids"):
        finding.vulnerability.cwe_id = cve_data["cwe_ids"][0]
        cve_fields.append("cwe_id")

    if cve_data.get("cvss_score") is not None:
        finding.vulnerability.cvss_score = cve_data["cvss_score"]
        cve_fields.append("cvss_score")

    if cve_data.get("cvss_vector"):
        finding.vulnerability.cvss_vector = cve_data["cvss_vector"]
        cve_fields.append("cvss_vector")

    if cve_fields:
        _add_provenance(
            finding,
            source="NVD",
            fields=cve_fields,
            source_record_id=finding.vulnerability.cve_id,
            source_url=cve_data.get("source_url"),
            source_version=cve_data.get("source_version"),
        )

    # -------------------------
    # EPSS intelligence
    # -------------------------

    if epss_data.get("epss_score") is not None:
        finding.threat.epss_score = epss_data["epss_score"]

        _add_provenance(
            finding,
            source="EPSS",
            fields=["epss_score"],
            source_record_id=finding.vulnerability.cve_id,
            source_url=epss_data.get("source_url"),
            source_version=epss_data.get("source_version"),
            metadata={
                "percentile": epss_data.get("percentile"),
                "date": epss_data.get("date"),
            },
        )

    # -------------------------
    # CISA KEV intelligence
    # -------------------------

    if "kev_listed" in kev_data:
        finding.threat.kev_listed = kev_data["kev_listed"]

        _add_provenance(
            finding,
            source="CISA_KEV",
            fields=["kev_listed"],
            source_record_id=finding.vulnerability.cve_id,
            source_url=kev_data.get("source_url"),
            source_version=kev_data.get("source_version"),
        )

    return finding
