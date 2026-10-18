"""
Tests for AI-assisted VAPT extraction.

Claude is replaced by canned responses, so these run offline and check
ASTRA's side of the contract: grounding, failure handling, fallback to
the rule-based parser, and persistence of AI provenance.

Run from the project root:  python test_ai_extractor.py
"""

import asyncio
import io
import json
import os
import tempfile
from pathlib import Path
from types import SimpleNamespace

import app.persistence.database as database

database.DATABASE_PATH = Path(tempfile.mkdtemp()) / "test_ai.db"

from fastapi.testclient import TestClient  # noqa: E402

import app.extraction.ai_extractor as ai  # noqa: E402
import app.main as main  # noqa: E402


REPORT = """
ACME Corp External Penetration Test - Findings

Finding 1: Remote Code Execution in Apache Log4j
Severity: Critical. CVSS 10.0 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H)
Host 203.0.113.10 (app01.acme.example) on port 8443 is internet-facing and
runs Log4j version 2.14.1, affected by CVE-2021-44228.
The JNDI lookup payload triggered an outbound LDAP connection to our server.

Finding 2: Reflected Cross-Site Scripting
Severity: Medium. CWE-79. Host 10.20.30.40 port 443, internal only.
The search parameter reflects unsanitised input into the response page.
"""


def finding(**overrides):
    base = {
        "title": "Remote Code Execution in Apache Log4j",
        "description": "Log4Shell on app01.",
        "severity": "CRITICAL",
        "cve_ids": ["CVE-2021-44228"],
        "cwe_ids": [],
        "cvss_score": 10.0,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "asset_ips": ["203.0.113.10"],
        "hostnames": ["app01.acme.example"],
        "ports": [8443],
        "protocol": "HTTPS",
        "urls": [],
        "product": "Log4j",
        "version": "2.14.1",
        "internet_facing": True,
        "authentication_required": False,
        "confidentiality_impact": "HIGH",
        "integrity_impact": "HIGH",
        "availability_impact": "HIGH",
        "remediation": "Upgrade Log4j.",
        "evidence_quote": "The JNDI lookup payload triggered an outbound LDAP connection to our server.",
        "confidence": 0.95,
    }
    base.update(overrides)
    return base


XSS = finding(
    title="Reflected Cross-Site Scripting",
    description=None,
    severity="MEDIUM",
    cve_ids=[],
    cwe_ids=["CWE-79"],
    cvss_score=None,
    cvss_vector=None,
    asset_ips=["10.20.30.40"],
    hostnames=[],
    ports=[443],
    protocol=None,
    product=None,
    version=None,
    internet_facing=False,
    authentication_required=None,
    confidentiality_impact=None,
    integrity_impact=None,
    availability_impact=None,
    remediation=None,
    evidence_quote="The search parameter reflects unsanitised input into the response page.",
    confidence=0.9,
)


def fake_message(payload, stop_reason="end_turn", model="claude-opus-5-5"):
    return SimpleNamespace(
        stop_reason=stop_reason,
        model=model,
        content=[SimpleNamespace(type="text", text=json.dumps(payload))],
    )


def use_response(message):
    async def fake_call(text):
        return message

    ai._call_claude = fake_call


def run(coro):
    return asyncio.run(coro)


# ------------------------------------------------------------
# 1. Grounding keeps report values and drops invented ones
# ------------------------------------------------------------

use_response(fake_message({
    "document_classification": "vapt_report",
    "findings": [
        finding(
            # Invented: neither appears in the report.
            cve_ids=["CVE-2021-44228", "CVE-2021-45046"],
            cwe_ids=["CWE-502"],
            asset_ips=["203.0.113.10", "203.0.113.99"],
        ),
        XSS,
    ],
}))

result = run(ai.extract_findings_with_ai(REPORT))
rce, xss = result["findings"]

assert result["findings_found"] == 2, "separate findings must not be merged"
assert rce["cves"] == ["CVE-2021-44228"]
assert rce["cwes"] == []
assert rce["asset_ips"] == ["203.0.113.10"]
assert rce["cvss_scores"] == ["10"]
assert rce["version"] == "2.14.1"
assert rce["exposure"] == "EXTERNAL"
assert rce["evidence_grounded"] is True
assert rce["extraction_confidence"] == 0.95
assert rce["requires_review"] is True
assert xss["cwes"] == ["CWE-79"] and xss["exposure"] == "INTERNAL"
assert any("CVE-2021-45046" in w for w in result["warnings"])
assert any("CWE-502" in w for w in result["warnings"])
assert any("203.0.113.99" in w for w in result["warnings"])
print("PASS grounding drops invented CVE/CWE/IP and keeps report values")


# ------------------------------------------------------------
# 2. Ungrounded values: CVSS, version, quote
# ------------------------------------------------------------

use_response(fake_message({
    "document_classification": "vapt_report",
    "findings": [
        finding(
            cvss_score=9.8,
            version="2.14",
            evidence_quote="Attackers fully compromised the domain controller.",
        )
    ],
}))

result = run(ai.extract_findings_with_ai(REPORT))
item = result["findings"][0]

assert item["cvss_scores"] == [], "9.8 is not in the report"
assert item["version"] is None, "2.14 only appears as part of 2.14.1"
assert item["evidence_grounded"] is False
assert item["extraction_confidence"] == ai.UNGROUNDED_CONFIDENCE_CAP
print("PASS ungrounded CVSS/version dropped, unquoted evidence lowers confidence")


# ------------------------------------------------------------
# 3. Model failures raise AIExtractionError
# ------------------------------------------------------------

for stop_reason, payload in (
    ("refusal", {"document_classification": "vapt_report", "findings": []}),
    ("max_tokens", {"document_classification": "vapt_report", "findings": []}),
):
    use_response(fake_message(payload, stop_reason=stop_reason))

    try:
        run(ai.extract_findings_with_ai(REPORT))
        raise AssertionError(f"{stop_reason} should raise")
    except ai.AIExtractionError:
        pass

use_response(SimpleNamespace(
    stop_reason="end_turn",
    model="claude-opus-5-5",
    content=[SimpleNamespace(type="text", text="not json")],
))

try:
    run(ai.extract_findings_with_ai(REPORT))
    raise AssertionError("invalid JSON should raise")
except ai.AIExtractionError:
    pass

print("PASS refusal, truncation and invalid output raise AIExtractionError")


# ------------------------------------------------------------
# 4. Upload endpoint: AI path, fallback, rules-only
# ------------------------------------------------------------

client = TestClient(main.app)

main.extract_pdf_document = lambda path: {
    "text": REPORT,
    "page_count": 1,
    "ocr_pages": [],
    "ocr_engine": None,
    "warnings": [],
}


def upload(extraction):
    before = set(Path("data/uploads").glob("*.pdf"))
    response = client.post(
        f"/api/documents/upload?extraction={extraction}",
        files={"file": ("test_ai_report.pdf", io.BytesIO(b"%PDF-1.4"), "application/pdf")},
    )
    # Uploads are stored under a server-generated id; remove whatever this
    # request created, including when processing failed afterwards.
    for path in set(Path("data/uploads").glob("*.pdf")) - before:
        path.unlink(missing_ok=True)
    return response


from app.domain.errors.models import AstraError, AstraErrorCode  # noqa: E402
import app.intelligence.enrichment.service as enrichment  # noqa: E402


async def source_offline(cve_id):
    # Same failure the real services raise when NVD/EPSS/KEV is unreachable.
    raise AstraError(
        code=AstraErrorCode.SOURCE_UNAVAILABLE,
        message="Source offline in tests.",
        source="test",
    )


# Keep official enrichment offline for these tests.
for name in ("get_cve", "get_epss", "get_kev"):
    setattr(enrichment, name, source_offline)

main.ai_extraction_available = lambda: True
use_response(fake_message({
    "document_classification": "vapt_report",
    "findings": [finding(), XSS],
}))

response = upload("auto")
body = response.json()

assert response.status_code == 200, body
assert body["extraction_method"] == "ai"
assert body["findings_found"] == 2

stored = main.FindingRepository().get_canonical(
    body["findings"][0]["finding"]["finding_id"]
)
provenance = [p for p in stored.intelligence_provenance if p.source == "AI_EXTRACTION"]

assert stored.requires_review is True
assert stored.extraction_confidence == 0.95
assert stored.asset.hostname == "app01.acme.example"
assert provenance and provenance[0].status == "unverified"
assert stored.assessment.priority is not None, "rule engine still prioritises"
print("PASS upload uses AI, persists provenance, rule engine assigns priority")


async def failing_call(text):
    raise ai.AIExtractionError("Could not reach the Anthropic API.")


ai._call_claude = failing_call

body = upload("auto").json()
assert body["extraction_method"] == "rules"
assert any("rule-based parser" in w for w in body["extraction_warnings"])

response = upload("ai")
assert response.status_code == 502

body = upload("rules").json()
assert body["extraction_method"] == "rules" and [w for w in body["extraction_warnings"] if not w.startswith("This exact file")] == []

main.ai_extraction_available = lambda: False
assert upload("ai").status_code == 503
assert upload("bogus").status_code == 400
print("PASS fallback to rules on AI failure; ai/rules/invalid modes behave")


# ------------------------------------------------------------
# 5. Availability switch
# ------------------------------------------------------------

saved = {k: os.environ.pop(k, None) for k in ("ANTHROPIC_API_KEY", "ASTRA_AI_EXTRACTION")}
os.environ["ANTHROPIC_API_KEY"] = "test"
assert ai.ai_extraction_available() is True
os.environ["ASTRA_AI_EXTRACTION"] = "off"
assert ai.ai_extraction_available() is False

for key, value in saved.items():
    os.environ.pop(key, None)
    if value is not None:
        os.environ[key] = value

print("PASS ASTRA_AI_EXTRACTION=off disables AI")
print("\nALL AI EXTRACTION TESTS PASSED")
