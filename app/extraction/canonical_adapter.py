from uuid import uuid4

from app.domain.models.canonical_finding import (
    CanonicalFinding,
    VulnerabilityContext,
    AssetContext,
    ImpactContext,
)


def finding_to_canonical(
    parsed: dict,
    *,
    source_document: str | None = None,
) -> list[CanonicalFinding]:
    """
    Convert deterministic parser output into ASTRA CanonicalFinding objects.

    Unknown information remains unknown.
    No CVE/CWE/CVSS values are fabricated.
    """

    canonical_findings: list[CanonicalFinding] = []

    for item in parsed.get("findings", []):

        cves = item.get("cves") or []
        cwes = item.get("cwes") or []
        cvss_scores = item.get("cvss_scores") or []
        asset_ips = item.get("asset_ips") or []
        ports = item.get("ports") or []

        cve_id = cves[0] if cves else None
        cwe_id = cwes[0] if cwes else None
        cvss_score = cvss_scores[0] if cvss_scores else None

        exposure = item.get("exposure")
        internet_facing = None

        if exposure == "EXTERNAL":
            internet_facing = True
        elif exposure == "INTERNAL":
            internet_facing = False

        cia = item.get("cia_impact") or {}

        finding = CanonicalFinding(
            finding_id=f"ASTRA-{uuid4().hex[:12].upper()}",
            title=item.get("title"),
            description=item.get("evidence"),

            vulnerability=VulnerabilityContext(
                cve_id=cve_id,
                cwe_id=cwe_id,
                cvss_score=cvss_score,
            ),

            asset=AssetContext(
                asset_ip=asset_ips[0] if asset_ips else None,
                port=ports[0] if ports else None,
                internet_facing=internet_facing,
            ),

            impact=ImpactContext(
                confidentiality=cia.get("confidentiality"),
                integrity=cia.get("integrity"),
                availability=cia.get("availability"),
            ),

            source_name="VAPT_REPORT",
            source_document=source_document,

            raw_fields=item,

            extraction_confidence=None,
            requires_review=item.get("requires_review", True),
        )

        canonical_findings.append(finding)

    return canonical_findings
