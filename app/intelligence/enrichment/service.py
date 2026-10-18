from datetime import datetime, timezone
from typing import Any

from app.domain.errors.models import AstraError
from app.domain.errors.models import AstraErrorCode
from app.domain.models.canonical_finding import CanonicalFinding
from app.domain.models.provenance import IntelligenceProvenance

from app.enrichment.cve_service import get_cve
from app.enrichment.epss_service import get_epss, get_epss_batch
from app.enrichment.kev_service import fetch_kev_catalog, get_kev
from app.knowledge.cpe_matcher import match_product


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


# Enough to cover a finding such as "outdated Apache" without flooding
# the feeds when a report pastes a whole advisory list into one finding.
MAX_CANDIDATE_CVES = 15
# Candidate CVEs shown to the analyst for a product/version match.
MAX_CPE_CANDIDATES = 5


async def select_primary_cve(
    finding: CanonicalFinding,
) -> list[AstraError]:
    """
    A finding that lists several CVEs ("Apache 2.4.49: CVE-2021-41773,
    CVE-2021-42013") is as urgent as the worst of them. Choose the CVE
    with the strongest exploitation evidence - CISA KEV first, then the
    highest EPSS - as the one the finding is scored on, and keep the
    others with their evidence for the analyst. A feed outage keeps the
    report's first CVE.
    """
    cves = [
        cve.upper()
        for cve in dict.fromkeys(
            [finding.vulnerability.cve_id, *(finding.raw_fields.get("cves") or [])]
        )
        if cve
    ][:MAX_CANDIDATE_CVES]

    if len(cves) < 2:
        return []

    errors: list[AstraError] = []
    kev_listed: dict[str, bool | None] = {cve: None for cve in cves}

    try:
        catalog = await fetch_kev_catalog()
        kev_listed = {cve: cve in catalog["by_cve"] for cve in cves}
    except AstraError as error:
        errors.append(error)

    epss, epss_errors = await get_epss_batch(cves)
    errors.extend(epss_errors)

    def strength(cve: str):
        return (
            kev_listed.get(cve) is True,
            (epss.get(cve) or {}).get("epss_score") or -1.0,
            -cves.index(cve),
        )

    primary = max(cves, key=strength)

    finding.vulnerability.cve_id = primary
    finding.raw_fields["related_cves"] = [
        {
            "cve_id": cve,
            "kev_listed": kev_listed.get(cve),
            "epss_score": (epss.get(cve) or {}).get("epss_score"),
            "primary": cve == primary,
        }
        for cve in cves
    ]

    if primary != cves[0]:
        _add_provenance(
            finding,
            source="ASTRA_CVE_SELECTION",
            fields=["cve_id"],
            source_record_id=primary,
            metadata={
                "reason": (
                    "Listed in CISA KEV"
                    if kev_listed.get(primary)
                    else "Highest EPSS of the CVEs in the finding"
                ),
                "candidates": cves,
            },
        )

    return errors


async def enrich_canonical_finding(
    finding: CanonicalFinding,
) -> tuple[CanonicalFinding, list[AstraError]]:

    errors: list[AstraError] = []

    errors.extend(await select_primary_cve(finding))

    cve_id = finding.vulnerability.cve_id

    # ==========================================
    # NO CVE -> PRODUCT/VERSION CPE CANDIDATES
    # ==========================================
    # A product and version usually match many CVEs, and the report did not
    # say which apply. Attaching one would score the finding on a guess, so
    # the matches are offered to the analyst as candidates, not used.
    if not cve_id:

        raw_fields = finding.raw_fields or {}

        product = raw_fields.get("product")
        version = raw_fields.get("version")

        if product:
            matches = match_product(
                product=product,
                version=version,
            )

            if matches:
                ranked = sorted(
                    matches,
                    key=lambda match: -(match.get("cvss_score") or 0),
                )
                finding.raw_fields["candidate_cves"] = [
                    {
                        "cve_id": match.get("cve_id"),
                        "cvss_score": match.get("cvss_score"),
                        "match_reason": match.get("match_reason"),
                    }
                    for match in ranked[:MAX_CPE_CANDIDATES]
                ]
                finding.raw_fields["candidate_cve_count"] = len(matches)

        if not cve_id:
            candidates = finding.raw_fields.get("candidate_cve_count")
            errors.append(
                AstraError(
                    code=AstraErrorCode.MISSING_DATA,
                    message=(
                        f"The report gives no CVE. {candidates} CVEs match the "
                        "product and version; confirm the one that applies."
                        if candidates
                        else "The report gives no CVE; the finding is scored "
                        "on the report's own evidence."
                    ),
                    source="enrichment",
                    details={
                        "finding_id": finding.finding_id,
                        "product": product,
                        "version": version,
                    },
                )
            )

            finding.requires_review = True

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
            # NVD's score replaces the one read from the report.
            finding.raw_fields["cvss_source"] = "NVD"
            cve_fields.append("cvss_score")

        if cve_data.get("cvss_vector"):
            finding.vulnerability.cvss_vector = cve_data["cvss_vector"]
            cve_fields.append("cvss_vector")

        if cve_fields:
            _add_provenance(
                finding,
                source="NVD",
                fields=cve_fields,
                source_record_id=cve_id,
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
