import ipaddress
import re

from app.domain.errors.models import AstraError, AstraErrorCode
from app.intelligence.models.vapt_finding import VAPTFinding


CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")
VALID_SEVERITIES = {"low", "medium", "high", "critical", "info", "informational"}


def validate_finding(finding: VAPTFinding) -> dict:
    errors: list[AstraError] = []
    warnings: list[AstraError] = []

    if finding.cve_id:
        cve = finding.cve_id.upper()
        if not CVE_PATTERN.fullmatch(cve):
            errors.append(AstraError(
                code=AstraErrorCode.VALIDATION_ERROR,
                message="CVE identifier format is invalid.",
                details={"field": "cve_id", "value": finding.cve_id},
            ))

    if finding.cvss_score is not None:
        if not 0.0 <= finding.cvss_score <= 10.0:
            errors.append(AstraError(
                code=AstraErrorCode.VALIDATION_ERROR,
                message="CVSS score must be between 0.0 and 10.0.",
                details={"field": "cvss_score", "value": finding.cvss_score},
            ))

    if finding.asset_ip:
        try:
            ipaddress.ip_address(finding.asset_ip)
        except ValueError:
            warnings.append(AstraError(
                code=AstraErrorCode.VALIDATION_ERROR,
                message="Asset IP address could not be validated.",
                details={"field": "asset_ip", "value": finding.asset_ip},
            ))

    if finding.port is not None:
        if not 1 <= finding.port <= 65535:
            errors.append(AstraError(
                code=AstraErrorCode.VALIDATION_ERROR,
                message="Port must be between 1 and 65535.",
                details={"field": "port", "value": finding.port},
            ))

    if finding.vendor_severity:
        severity = finding.vendor_severity.strip().lower()
        if severity not in VALID_SEVERITIES:
            warnings.append(AstraError(
                code=AstraErrorCode.VALIDATION_ERROR,
                message="Vendor severity value is not recognized.",
                details={
                    "field": "vendor_severity",
                    "value": finding.vendor_severity,
                },
            ))

    if not finding.asset_ip and not finding.hostname and not finding.asset_name:
        warnings.append(AstraError(
            code=AstraErrorCode.MISSING_DATA,
            message="No asset identifier was extracted.",
            details={"field": "asset"},
        ))

    if not finding.title and not finding.description:
        warnings.append(AstraError(
            code=AstraErrorCode.MISSING_DATA,
            message="Finding has neither a title nor description.",
            details={"field": "finding"},
        ))

    if not finding.evidence:
        warnings.append(AstraError(
            code=AstraErrorCode.MISSING_DATA,
            message="No evidence was extracted from the report.",
            details={"field": "evidence"},
        ))

    return {
        "valid": len(errors) == 0,
        "errors": [error.model_dump(mode="json") for error in errors],
        "warnings": [warning.model_dump(mode="json") for warning in warnings],
        "requires_review": bool(errors or warnings),
    }
