from typing import Any

from app.intelligence.models.vapt_finding import VAPTFinding
from app.models.vulnerability import Vulnerability


def build_vulnerability(
    finding: VAPTFinding,
    cve_data: dict[str, Any] | None = None,
    epss_data: dict[str, Any] | None = None,
    kev_data: dict[str, Any] | None = None,
) -> Vulnerability:
    cve_data = cve_data or {}
    epss_data = epss_data or {}
    kev_data = kev_data or {}

    if not finding.asset_name:
        raise ValueError(
            "ASTRA reasoning requires an asset_name. "
            "The VAPT finding did not provide one."
        )

    cwe_ids = cve_data.get("cwe_ids") or []
    cwe_id = finding.cwe_id or (cwe_ids[0] if cwe_ids else None)

    return Vulnerability(
        cve_id=finding.cve_id,
        cwe_id=cwe_id,
        cvss_score=cve_data.get("cvss_score", finding.cvss_score),
        cvss_vector=cve_data.get("cvss_vector", finding.cvss_vector),
        epss_score=epss_data.get("epss_score"),
        kev_listed=bool(kev_data.get("kev_listed", False)),
        cti_available=False,
        asset_name=finding.asset_name,
        asset_ip=finding.asset_ip,
        internet_facing=False,
        asset_criticality="medium",
        data_sensitivity="medium",
        confidentiality_impact="medium",
        integrity_impact="medium",
        availability_impact="medium",
    )
