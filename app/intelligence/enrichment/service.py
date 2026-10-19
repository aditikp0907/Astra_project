from datetime import datetime, timezone
from typing import Any

from app.diagnostics import step
from app.domain.errors.models import AstraError
from app.domain.errors.models import AstraErrorCode
from app.domain.models.canonical_finding import CanonicalFinding
from app.domain.models.provenance import IntelligenceProvenance

from app.enrichment.cve_service import get_cve
from app.enrichment.epss_service import get_epss, get_epss_batch, remember as remember_epss
from app.enrichment.kev_service import fetch_kev_catalog, get_kev
from app.enrichment.nvd_limiter import NvdBusy
from app.enrichment import certin
from app.enrichment.version_cves import cves_for_version, detect_products
from app.knowledge.cpe_matcher import match_product
from app.knowledge.weakness import classify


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


# Version matches kept on the finding for the analyst (strongest first).
MAX_VERSION_CVES_SHOWN = 10


async def match_version_cves(finding: CanonicalFinding) -> list[AstraError]:
    """
    Score a CVE-less finding on the strongest known CVE of the product
    version it names, found in NVD by CPE. See app/enrichment/version_cves.py.
    """
    raw = finding.raw_fields
    labelled = " ".join(
        part for part in (raw.get("product"), raw.get("version")) if part
    )
    products = detect_products(finding.title, labelled, finding.description)
    if not products:
        return []

    target = products[0]
    try:
        with step("NVD: CVEs for version", product=f"{target['name']} {target['version']}"):
            matches = await cves_for_version(target["cpe"])
    except NvdBusy as busy:
        return [
            AstraError(
                code=AstraErrorCode.RATE_LIMITED,
                message=f"NVD is busy; the CVEs of {target['name']} {target['version']} are added in the background.",
                source="NVD",
                details={"cpe": target["cpe"], "deferred": True, "wait_seconds": round(busy.args[0], 1)},
                retryable=True,
            )
        ]
    except Exception as error:  # NVD unreachable or rate-limited
        return [
            AstraError(
                code=AstraErrorCode.SOURCE_UNAVAILABLE,
                message=(
                    f"NVD could not be asked which CVEs affect {target['name']} "
                    f"{target['version']}; try Refresh later."
                ),
                source="NVD",
                details={"cpe": target["cpe"], "error": str(error)},
                retryable=True,
            )
        ]

    raw["version_match"] = {
        "product": target["name"],
        "version": target["version"],
        "cpe": target["cpe"],
        "cve_count": len(matches),
    }
    if not matches:
        return []

    errors: list[AstraError] = []
    cve_ids = [match["cve_id"] for match in matches]
    kev: set[str] = set()
    try:
        catalog = await fetch_kev_catalog()
        kev = {cve for cve in cve_ids if cve in catalog["by_cve"]}
    except AstraError as error:
        errors.append(error)
    epss, epss_errors = await get_epss_batch(cve_ids)
    errors.extend(epss_errors)

    cvss = {match["cve_id"]: match["cvss_score"] for match in matches}
    # Unknown, not "not listed", when the KEV catalogue could not be read.
    kev_known = catalog_known(errors)

    def strength(cve: str):
        return (
            cve in kev,
            (epss.get(cve) or {}).get("epss_score") or -1.0,
            cvss.get(cve) or -1.0,
        )

    ranked = sorted(cve_ids, key=strength, reverse=True)
    raw["version_match"]["kev_count"] = len(kev)

    def listed(cve: str, primary: str | None) -> dict:
        return {
            "cve_id": cve,
            "kev_listed": (cve in kev) if kev_known else None,
            "epss_score": (epss.get(cve) or {}).get("epss_score"),
            "cvss_score": cvss.get(cve),
            "primary": cve == primary,
            "source": "version",
        }

    # A finding about another weakness ("Default credentials on Jenkins
    # 2.150") keeps its subject: the version's CVEs are an extra
    # observation, not this finding's score. They drive the score only for
    # findings about the software itself ("Outdated Apache 2.4.49").
    weakness = classify(finding.title, finding.description)
    if weakness and weakness["cwe_id"] != "CWE-1104":
        raw["version_match"]["scored"] = False
        raw["version_match"]["top_cves"] = [
            listed(cve, None) for cve in ranked[:MAX_VERSION_CVES_SHOWN]
        ]
        return errors

    raw["version_match"]["scored"] = True
    primary = ranked[0]

    finding.vulnerability.cve_id = primary
    finding.requires_review = True
    raw["cve_source"] = "version_match"
    raw["related_cves"] = [listed(cve, primary) for cve in ranked[:MAX_VERSION_CVES_SHOWN]]

    _add_provenance(
        finding,
        source="NVD_CPE",
        fields=["cve_id"],
        source_record_id=primary,
        source_url="https://nvd.nist.gov/",
        metadata={
            "product": target["name"],
            "version": target["version"],
            "cpe": target["cpe"],
            "matched_cves": len(matches),
            "kev_listed": sorted(kev),
            "reason": (
                "Listed in CISA KEV"
                if primary in kev
                else "Highest EPSS of the CVEs affecting this version"
            ),
        },
    )
    return errors


def catalog_known(errors: list[AstraError]) -> bool:
    """True when the KEV catalogue was read (no CISA error recorded)."""
    return not any(error.source == "CISA_KEV" for error in errors)


async def enrich_canonical_finding(
    finding: CanonicalFinding,
) -> tuple[CanonicalFinding, list[AstraError]]:

    errors: list[AstraError] = []

    errors.extend(await select_primary_cve(finding))

    # No CVE in the report: look up the CVEs affecting the product version
    # it names ("Apache 2.4.49").
    if not finding.vulnerability.cve_id:
        errors.extend(await match_version_cves(finding))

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
        with step("NVD: CVE details", cve=cve_id):
            cve_data = await get_cve(cve_id)

        cve_fields: list[str] = []

        # The first fixed version per product: the remediation plan names it.
        if cve_data.get("fixed_versions"):
            finding.raw_fields["fixed_versions"] = cve_data["fixed_versions"]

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
        with step("FIRST: EPSS", cve=cve_id):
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
        with step("CISA: KEV", cve=cve_id):
            kev_data = await get_kev(cve_id)

        if "kev_listed" in kev_data:
            finding.threat.kev_listed = kev_data["kev_listed"]
            if kev_data.get("kev_listed"):
                # CISA's required action and federal due date for this CVE.
                finding.raw_fields["kev_required_action"] = kev_data.get("required_action")
                finding.raw_fields["kev_due_date"] = kev_data.get("due_date")
                finding.raw_fields["kev_ransomware"] = kev_data.get("known_ransomware_use")

            _add_provenance(
                finding,
                source="CISA_KEV",
                fields=["kev_listed"],
                source_record_id=cve_id,
                source_url=kev_data.get("source_url"),
            )

    except AstraError as error:
        errors.append(error)

    # =========================
    # CERT-In (India)
    # =========================
    # Local cache only: never waits on the network during an upload.
    with step("CERT-In: vulnerability notes", cve=cve_id):
        candidates = [cve_id] + [
            str(c).upper() for c in (finding.raw_fields.get("cves") or []) if str(c).upper() != cve_id
        ]
        matches = [m for m in (certin.lookup(c) for c in candidates[:15]) if m]
    if matches:
        best = next((m for m in matches if m["exploited"]), matches[0])
        finding.raw_fields["certin"] = best
        if best["exploited"]:
            finding.threat.exploited_in_wild = True
        _add_provenance(
            finding,
            source="CERT_IN",
            fields=["exploited_in_wild"] if best["exploited"] else [],
            source_record_id=best["code"],
            source_url=best["url"],
            source_version=best.get("date"),
            metadata={"severity": best.get("severity"), "exploited": best["exploited"]},
        )

    return finding, errors


async def prefetch_intelligence(cve_ids: list[str]) -> list[AstraError]:
    """
    Before a report's findings are assessed: download the CISA KEV catalog
    once and fetch EPSS for every CVE in one batched request, so each
    finding reads them from cache instead of asking the feeds again.
    """
    errors: list[AstraError] = []
    unique = sorted({cve.strip().upper() for cve in cve_ids if cve})
    try:
        with step("CISA: KEV catalog"):
            await fetch_kev_catalog()
    except AstraError as error:
        errors.append(error)
    if unique:
        with step("FIRST: EPSS batch", cves=len(unique)):
            results, batch_errors = await get_epss_batch(unique)
        remember_epss(results)
        errors.extend(batch_errors)
    return errors
