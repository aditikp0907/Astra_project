from pathlib import Path

path = Path("app/intelligence/ingestion/validator.py")

path.write_text(r'''
import ipaddress
import re

from app.intelligence.models.vapt_finding import VAPTFinding
from app.intelligence.models.errors import ErrorCode
from app.intelligence.models.error_response import IntelligenceError


CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")
VALID_SEVERITIES = {"low", "medium", "high", "critical", "info", "informational"}


def validate_finding(finding: VAPTFinding) -> dict:
    errors: list[IntelligenceError] = []
    warnings: list[IntelligenceError] = []

    if finding.cve_id:
        cve = finding.cve_id.upper()

        if not CVE_PATTERN.fullmatch(cve):
            errors.append(
                IntelligenceError(
                    code=ErrorCode.VALIDATION_ERROR,
                    message="CVE identifier format is invalid.",
                    details={"field": "cve_id", "value": finding.cve_id},
                    retryable=False,
                )
            )

    if finding.cvss_score is not None:
        if not 0.0 <= finding.cvss_score <= 10.0:
            errors.append(
                IntelligenceError(
                    code=ErrorCode.VALIDATION_ERROR,
                    message="CVSS score must be between 0.0 and 10.0.",
                    details={"field": "cvss_score", "value": str(finding.cvss_score)},
                    retryable=False,
                )
            )

    if finding.asset_ip:
        try:
            ipaddress.ip_address(finding.asset_ip)
        except ValueError:
            warnings.append(
                IntelligenceError(
                    code=ErrorCode.VALIDATION_ERROR,
                    message="Asset IP address could not be validated.",
                    details={"field": "asset_ip", "value": finding.asset_ip},
                    retryable=False,
                )
            )

    if finding.port is not None:
        if not 1 <= finding.port <= 65535:
            errors.append(
                IntelligenceError(
                    code=ErrorCode.VALIDATION_ERROR,
                    message="Port must be between 1 and 65535.",
                    details={"field": "port", "value": str(finding.port)},
                    retryable=False,
                )
            )

    if finding.vendor_severity:
        severity = finding.vendor_severity.strip().lower()

        if severity not in VALID_SEVERITIES:
            warnings.append(
                IntelligenceError(
                    code=ErrorCode.VALIDATION_ERROR,
                    message="Vendor severity value is not recognized.",
                    details={
                        "field": "vendor_severity",
                        "value": finding.vendor_severity,
                    },
                    retryable=False,
                )
            )

    if not finding.asset_ip and not finding.hostname and not finding.asset_name:
        warnings.append(
            IntelligenceError(
                code=ErrorCode.MISSING_DATA,
                message="No asset identifier was extracted.",
                details={"field": "asset"},
                retryable=False,
            )
        )

    if not finding.title and not finding.description:
        warnings.append(
            IntelligenceError(
                code=ErrorCode.MISSING_DATA,
                message="Finding has neither a title nor description.",
                details={"field": "finding"},
                retryable=False,
            )
        )

    if not finding.evidence:
        warnings.append(
            IntelligenceError(
                code=ErrorCode.MISSING_DATA,
                message="No evidence was extracted from the report.",
                details={"field": "evidence"},
                retryable=False,
            )
        )

    return {
        "valid": len(errors) == 0,
        "errors": [error.model_dump() for error in errors],
        "warnings": [warning.model_dump() for warning in warnings],
        "requires_review": bool(errors or warnings),
    }
''', encoding="utf-8")

print("✓ Validator connected to IntelligenceError")

from app.intelligence.ingestion.normalizer import normalize_fields
from app.intelligence.ingestion.validator import validate_finding

test = normalize_fields({
    "CVE": "invalid",
    "CVSS": "15",
    "Port": "99999",
})

result = validate_finding(test)

print("\n===== STANDARDIZED ERROR TEST =====")
print(result)

assert result["valid"] is False
assert result["requires_review"] is True
assert result["errors"][0]["code"] == "validation_error"

print("\n✓ STANDARDIZED ERROR CHECK PASSED")
