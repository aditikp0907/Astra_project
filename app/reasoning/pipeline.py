from app.domain.models.canonical_finding import CanonicalFinding
from app.knowledge.enrichment import enrich_cve
from app.reasoning.engine import calculate_priority


def enrich_and_prioritize(
    finding: CanonicalFinding,
) -> CanonicalFinding:
    """
    ASTRA enrichment + deterministic prioritisation pipeline.

    CVE enrichment:
        NVD -> CVSS + CWE
        FIRST EPSS -> exploitation likelihood
        CISA KEV -> known exploited vulnerability status

    Important:
        KEV status and independent CTI exploitation evidence
        remain separate signals.
    """

    cve_id = finding.vulnerability.cve_id

    # ------------------------------------------------------------
    # No CVE
    # ------------------------------------------------------------

    if not cve_id:
        finding.assessment = calculate_priority(finding)
        finding.requires_review = True
        return finding

    # ------------------------------------------------------------
    # Local knowledge-base enrichment
    # ------------------------------------------------------------

    enrichment = enrich_cve(cve_id)

    if enrichment is None:
        finding.assessment = calculate_priority(finding)
        finding.requires_review = True
        return finding

    cve = enrichment["cve"]
    cwes = enrichment["cwes"]
    epss = enrichment["epss"]
    kev = enrichment["kev"]

    # ------------------------------------------------------------
    # CVSS
    # ------------------------------------------------------------

    if finding.vulnerability.cvss_score is None:
        finding.vulnerability.cvss_score = cve["cvss_score"]

    if finding.vulnerability.cvss_vector is None:
        finding.vulnerability.cvss_vector = cve["cvss_vector"]

    # ------------------------------------------------------------
    # CWE
    # ------------------------------------------------------------

    if finding.vulnerability.cwe_id is None and cwes:
        finding.vulnerability.cwe_id = cwes[0]

    # ------------------------------------------------------------
    # EPSS
    # ------------------------------------------------------------

    if epss is not None:
        finding.threat.epss_score = epss["epss_score"]

    # ------------------------------------------------------------
    # CISA KEV
    #
    # KEV is kept separate from exploited_in_wild.
    # We do NOT manufacture independent CTI evidence.
    # ------------------------------------------------------------

    finding.threat.kev_listed = kev is not None

    # Do not set:
    # finding.threat.exploited_in_wild = True
    #
    # That field should only be populated when an independent
    # exploitation-in-the-wild source provides that evidence.

    # ------------------------------------------------------------
    # Calculate ASTRA priority
    # ------------------------------------------------------------

    finding.assessment = calculate_priority(finding)

    # ------------------------------------------------------------
    # Human review
    # ------------------------------------------------------------

    finding.requires_review = (
        finding.assessment.confidence < 70
        or kev is None
    )

    return finding
