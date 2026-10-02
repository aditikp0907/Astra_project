from app.domain.errors.models import AstraErrorCode
from app.intelligence.ingestion.validator import validate_finding
from app.intelligence.models.vapt_finding import VAPTFinding


finding = VAPTFinding(
    cve_id="CVE-2024-1234",
    cvss_score=15.0,
    port=99999,
)

result = validate_finding(finding)

print("===== ASTRA ERROR MODEL TEST =====")
print(result)

assert result["valid"] is False
assert result["requires_review"] is True

assert result["errors"][0]["code"] == AstraErrorCode.VALIDATION_ERROR.value
assert result["errors"][1]["code"] == AstraErrorCode.VALIDATION_ERROR.value

assert any(
    warning["code"] == AstraErrorCode.MISSING_DATA.value
    for warning in result["warnings"]
)

print("\n? ASTRA ERROR MODEL TEST PASSED")
