from datetime import datetime, timezone
from typing import Any

from app.domain.errors.models import AstraError, AstraErrorCode
from app.domain.models.canonical_finding import CanonicalFinding
from app.domain.models.provenance import IntelligenceProvenance

from app.enrichment.cve_service import get_cve
from app.enrichment.epss_service import get_epss
from app.enrichment.kev_service import get_kev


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


async def enrich_canonical_finding(
    finding: CanonicalFinding,
) -> tuple[CanonicalFinding, list[AstraError]]:
    """
    Enrich a canonical finding using available external intelligence.

    Important:
    - One source failure does not stop the entire enrichment process.
    - Unknown values remain unknown.
    - Every successful source records provenance.
    - Source failures are returned as structured AstraError objects.
    """

    errors: list[AstraError] = []

    cve_id = finding.vulnerability.cve_id

    if not cve_id:
        errors.append(
            AstraError(
                code=AstraErrorCode.MISSING_DATA,
                message="CVE ID is unavailable; vulnerability intelligence was skipped.",
                source="enrichment",
                details={"finding_id": finding.finding_id},
            )
        )
        return finding, errors

    # =========================
    # NVD / CVE
    # =========================
    try:
        cve_data = await get_cve(cve_id)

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
                source_version=cve_data.get("last_modified"),
            )

    except AstraError as error:
        errors.append(error)

    # =========================
    # EPSS
    # =========================
    try:
        epss_data = await get_epss(cve_id)

        if epss_data.get("epss_score") is not None:
            finding.threat.epss_score = epss_data["epss_score"]

            _add_provenance(
                finding,
                source="EPSS",
                fields=["epss_score"],
                source_record_id=cve_id,
                source_url=epss_data.get("source_url"),
                source_version=epss_data.get("date"),
                metadata={
                    "percentile": epss_data.get("percentile"),
                    "date": epss_data.get("date"),
                },
            )

    except AstraError as error:
        errors.append(error)

    # =========================
    # CISA KEV
    # =========================
    try:
        kev_data = await get_kev(cve_id)

        if "kev_listed" in kev_data:
            finding.threat.kev_listed = kev_data["kev_listed"]

            _add_provenance(
                finding,
                source="CISA_KEV",
                fields=["kev_listed"],
                source_record_id=cve_id,
                source_url=kev_data.get("source_url"),
            )

    except AstraError as error:
        errors.append(error)

    return finding, errors
