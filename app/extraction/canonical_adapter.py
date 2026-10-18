from uuid import uuid4

from app.domain.models.canonical_finding import (
    CanonicalFinding,
    VulnerabilityContext,
    AssetContext,
    ImpactContext,
    ThreatContext,
)
from app.domain.models.provenance import IntelligenceProvenance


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
        hostnames = item.get("hostnames") or []

        finding = CanonicalFinding(
            finding_id=f"ASTRA-{uuid4().hex[:12].upper()}",
            title=item.get("title"),
            description=item.get("description") or item.get("evidence"),

            vulnerability=VulnerabilityContext(
                cve_id=cve_id,
                cwe_id=cwe_id,
                cvss_score=cvss_score,
                cvss_vector=item.get("cvss_vector"),
                reported_severity=item.get("severity"),
            ),

            asset=AssetContext(
                asset_ip=asset_ips[0] if asset_ips else None,
                hostname=hostnames[0] if hostnames else None,
                port=ports[0] if ports else None,
                protocol=item.get("protocol"),
                internet_facing=internet_facing,
            ),

            threat=ThreatContext(
                exploit_demonstrated=(
                    True if item.get("exploitation_demonstrated") else None
                ),
            ),

            impact=ImpactContext(
                confidentiality=cia.get("confidentiality"),
                integrity=cia.get("integrity"),
                availability=cia.get("availability"),
            ),

            source_name="VAPT_REPORT",
            source_document=source_document,

            raw_fields=item,

            extraction_confidence=item.get("extraction_confidence"),
            requires_review=item.get("requires_review", True),
        )

        if item.get("extraction_method") == "ai":
            # Report-derived values are unverified until an analyst
            # reviews them; official enrichment adds its own provenance.
            finding.intelligence_provenance.append(
                IntelligenceProvenance(
                    source="AI_EXTRACTION",
                    source_record_id=source_document,
                    status="unverified",
                    fields=[
                        field
                        for field, value in (
                            ("cve_id", cve_id),
                            ("cwe_id", cwe_id),
                            ("cvss_score", cvss_score),
                            ("asset_ip", asset_ips),
                            ("port", ports),
                            ("internet_facing", internet_facing),
                        )
                        if value not in (None, [])
                    ],
                    metadata={
                        "model": item.get("extraction_model"),
                        "evidence_grounded": item.get("evidence_grounded"),
                        "grounding_warnings": item.get("grounding_warnings", []),
                    },
                )
            )

        canonical_findings.append(finding)

    return canonical_findings
