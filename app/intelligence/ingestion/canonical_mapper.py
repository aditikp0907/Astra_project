from app.domain.models.canonical_finding import (
    AssetContext,
    CanonicalFinding,
    ImpactContext,
    ThreatContext,
    VulnerabilityContext,
)
from app.intelligence.models.vapt_finding import VAPTFinding


def map_vapt_to_canonical(
    finding: VAPTFinding,
    *,
    finding_id: str,
) -> CanonicalFinding:
    """
    Convert a normalized VAPT finding into ASTRA's canonical model.

    Important:
    - Unknown values remain None.
    - Vendor-provided values are preserved.
    - No environmental values are invented.
    - Enrichment is handled separately.
    """

    return CanonicalFinding(
        finding_id=finding_id,
        title=finding.title,
        description=finding.description,

        vulnerability=VulnerabilityContext(
            cve_id=finding.cve_id,
            cwe_id=finding.cwe_id,
            cvss_score=finding.cvss_score,
            cvss_vector=finding.cvss_vector,
        ),

        asset=AssetContext(
            asset_name=finding.asset_name,
            asset_ip=finding.asset_ip,
            hostname=finding.hostname,
            port=finding.port,
            protocol=finding.protocol,
        ),

        threat=ThreatContext(),

        impact=ImpactContext(),

        source_name=(
            finding.document.source_name
            if finding.document
            else None
        ),

        source_document=(
            finding.document.filename
            if finding.document
            else None
        ),

        raw_fields=finding.raw_fields,
        extraction_confidence=finding.extraction_confidence,
        requires_review=finding.requires_review,
    )
