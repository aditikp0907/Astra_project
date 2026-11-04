"""Rule-based VAPT extraction, CVSS vectors, PDF/OCR and report re-uploads."""

import pytest

from app.documents import pdf_service
from app.domain.models.canonical_finding import (
    AssetContext,
    CanonicalFinding,
    ThreatContext,
    VulnerabilityContext,
)
from app.domain.models.enums import AnalystDecision
from app.extraction.canonical_adapter import finding_to_canonical
from app.extraction.cvss import base_score, find_vector
from app.extraction.finding_parser import extract_findings
from app.persistence import database
from app.persistence.repository import (
    FindingRepository,
    carry_over_history,
    finding_fingerprint,
)
from app.persistence.schema import initialize_database
from app.reasoning.engine import calculate_priority


CONSULTANCY_REPORT = """\
Acme Health - External Penetration Test Report
Confidential - Acme Health
Table of Contents
1. Executive Summary ........................ 3
4.1 SQL Injection in Patient Portal Login ........ 7
Confidential - Acme Health
1. Executive Summary
The platform is designed for high availability. Overall risk is medium.
3. Summary of Findings
1 SQL Injection in Patient Portal Login Critical
2 Outdated Apache HTTP Server High
Confidential - Acme Health
4.1 SQL Injection in Patient Portal Login
Severity: Critical
CVSS v3.1 Base Score: 9.8
CVSS Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
CWE: CWE-89
Affected Host: https://portal.acmehealth.com/login.php (203.0.113.10) port 443
Description: The username parameter is concatenated into a SQL query.
Proof of Concept: The tester was able to extract the users table.
Recommendation: Use parameterised queries.
4.2 Outdated Apache HTTP Server
Risk Rating: High
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
Affected Host: vpn.acmehealth.com (203.0.113.20), Port: 443/tcp
Description: Apache 2.4.49 is affected by CVE-2021-41773 and CVE-2021-42013.
Remediation: Upgrade Apache HTTP Server to 2.4.51 or later.
5. Conclusion
We recommend fixing high severity issues first.
"""


def by_title(result):
    return {finding["title"]: finding for finding in result["findings"]}


# ============================================================
# Segmentation across report styles
# ============================================================

def test_consultancy_report_yields_one_finding_per_section():
    result = extract_findings(CONSULTANCY_REPORT)
    findings = by_title(result)

    # The summary-table rows merge into their detail sections.
    assert set(findings) == {
        "SQL Injection in Patient Portal Login",
        "Outdated Apache HTTP Server",
    }
    sqli = findings["SQL Injection in Patient Portal Login"]
    assert sqli["severity"] == "CRITICAL"
    assert sqli["cvss_scores"] == ["9.8"]
    assert sqli["cwes"] == ["CWE-89"]
    assert sqli["asset_ips"] == ["203.0.113.10"]
    assert sqli["hostnames"] == ["portal.acmehealth.com"]
    assert sqli["ports"] == [443]
    assert sqli["exposure"] == "EXTERNAL"  # from "External Penetration Test"
    assert sqli["exploitation_demonstrated"] is True
    assert sqli["remediation"] == "Use parameterised queries."


def test_exploitation_phrase_split_across_lines_is_found():
    text = """\
Finding 1: SQL Injection in Transaction Search
Severity: Critical
Evidence: Entering a single quote returned a database error. With a UNION payload the tester
was able to extract the names of other customers.

Finding 2: Missing Security Headers
Severity: Low
Evidence: The tester was not
able to exploit this directly.
"""
    findings = by_title(extract_findings(text))
    assert findings["SQL Injection in Transaction Search"]["exploitation_demonstrated"] is True
    assert findings["Missing Security Headers"]["exploitation_demonstrated"] is False


def test_cvss_vector_version_is_never_read_as_a_score():
    apache = by_title(extract_findings(CONSULTANCY_REPORT))["Outdated Apache HTTP Server"]
    # "CVSS:3.1/..." must not become a 3.1 score; the vector gives 7.5.
    assert apache["cvss_scores"] == ["7.5"]
    assert apache["cvss_source"] == "computed from report vector"
    assert apache["cves"] == ["CVE-2021-41773", "CVE-2021-42013"]


def test_finding_keyword_and_id_headings():
    text = """\
Finding 1: SMB Signing Not Required
Risk: Medium
Hosts: 10.0.0.15, 10.0.0.16
Solution: Enable SMB signing.

Finding 2: Default Credentials on Jenkins
Risk: Critical
Host: 10.0.0.40 Port 8080
We were able to log in with admin/admin.

VAPT-003 Stored Cross-Site Scripting
Severity: High
URL: https://shop.example.com/review
"""
    findings = by_title(extract_findings(text))

    assert set(findings) == {
        "SMB Signing Not Required",
        "Default Credentials on Jenkins",
        "Stored Cross-Site Scripting",
    }
    assert findings["SMB Signing Not Required"]["asset_ips"] == ["10.0.0.15", "10.0.0.16"]
    assert findings["Default Credentials on Jenkins"]["ports"] == [8080]
    assert findings["Default Credentials on Jenkins"]["exploitation_demonstrated"] is True
    assert findings["Stored Cross-Site Scripting"]["hostnames"] == ["shop.example.com"]


def test_scanner_rows_are_one_finding_per_asset():
    text = """\
Plugin CVE Severity CVSS Host
Apache Log4j RCE CVE-2021-44228 Critical 10.0 10.1.1.5
Apache Log4j RCE CVE-2021-44228 Critical 10.0 10.1.1.6
OpenSSH user enumeration CVE-2018-15473 Medium 5.3 10.1.1.7
"""
    result = extract_findings(text)

    assert result["segmentation"] == "table_rows"
    assert [f["asset_ips"] for f in result["findings"]] == [
        ["10.1.1.5"], ["10.1.1.6"], ["10.1.1.7"]
    ]
    assert result["findings"][0]["title"] == "Apache Log4j RCE"
    assert result["findings"][0]["cvss_scores"] == ["10"]
    assert result["findings"][2]["severity"] == "MEDIUM"


def test_non_security_document_produces_no_finding():
    text = (
        "Quarterly business review. Revenue grew in the high single digits. "
        "Version 2.4.1.0 of the brochure was released. The risk of churn is medium."
    )
    assert extract_findings(text)["findings_found"] == 0


def test_methodology_sections_are_not_findings():
    text = """\
2. Methodology
We followed the OWASP Testing Guide and rated issues as High, Medium or Low.
3. Scope
Targets: 10.0.0.0/24
4.1 Weak TLS Configuration
Severity: Low
Host: 10.0.0.9
"""
    assert [f["title"] for f in extract_findings(text)["findings"]] == [
        "Weak TLS Configuration"
    ]


# ============================================================
# False-positive guards
# ============================================================

def test_ruled_out_cves_are_not_attached():
    text = """\
Finding 1: Outdated OpenSSL
Severity: Medium
Host: 10.0.0.5
The host runs OpenSSL 1.0.1 and is affected by CVE-2016-2107.
The host is not vulnerable to CVE-2014-0160. CVE-2021-44228 has been patched.
"""
    finding = extract_findings(text)["findings"][0]

    assert finding["cves"] == ["CVE-2016-2107"]
    assert finding["ruled_out_cves"] == ["CVE-2014-0160", "CVE-2021-44228"]


def test_theoretical_impact_is_not_demonstrated_exploitation():
    text = """\
Finding 1: Missing Security Headers
Severity: Low
Host: https://portal.example.com
An attacker could exploit this. Exploitation was not confirmed and we were
not able to exploit it.
"""
    assert extract_findings(text)["findings"][0]["exploitation_demonstrated"] is False


def test_version_numbers_are_not_ip_addresses():
    text = """\
Finding 1: Outdated Component
Severity: Low
Running version 10.2.3.4 of the agent on 192.168.1.20.
"""
    assert extract_findings(text)["findings"][0]["asset_ips"] == ["192.168.1.20"]


def test_severity_requires_a_rating_label_not_a_stray_word():
    text = """\
Finding 1: Directory Listing Enabled
CWE-548
The cluster provides high availability.
Host: 10.0.0.7
"""
    assert extract_findings(text)["findings"][0]["severity"] is None


# ============================================================
# CVSS v3 calculator
# ============================================================

@pytest.mark.parametrize(
    "vector, expected",
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_cvss_base_score_matches_first_reference(vector, expected):
    assert base_score(vector) == expected


def test_invalid_or_v4_vectors_are_not_scored():
    assert base_score("CVSS:3.1/AV:N/AC:L") is None
    assert base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N") is None
    assert find_vector("(CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)") == (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    )


# ============================================================
# Scoring model 2.1 inputs from reports
# ============================================================

def finding(**kwargs) -> CanonicalFinding:
    return CanonicalFinding(
        finding_id="T",
        vulnerability=VulnerabilityContext(**kwargs.pop("vulnerability", {})),
        threat=ThreatContext(**kwargs.pop("threat", {})),
        asset=AssetContext(**kwargs.pop("asset", {})),
        **kwargs,
    )


def test_reported_severity_used_only_without_cvss():
    rated = calculate_priority(finding(vulnerability={"reported_severity": "CRITICAL"}))
    severity = next(f for f in rated.factors if f.name == "technical_severity")
    assert severity.source == "reported"
    assert severity.value == 0.95

    # A CVSS score always wins over the report's label.
    scored = calculate_priority(
        finding(vulnerability={"reported_severity": "CRITICAL", "cvss_score": 4.0})
    )
    severity = next(f for f in scored.factors if f.name == "technical_severity")
    assert severity.source == "observed"
    assert severity.value == 0.4


def test_reported_severity_counts_half_towards_confidence():
    unknown = calculate_priority(finding())
    rated = calculate_priority(finding(vulnerability={"reported_severity": "HIGH"}))
    assert rated.confidence - unknown.confidence == 15  # half of the 0.30 weight


def test_informational_findings_stay_low():
    result = calculate_priority(
        finding(
            vulnerability={"reported_severity": "INFO"},
            asset={"internet_facing": True},
        )
    )
    assert result.priority.value == "LOW"


def test_demonstrated_exploitation_raises_but_is_not_kev():
    base = {"vulnerability": {"cvss_score": 9.8}, "asset": {"internet_facing": True}}
    theoretical = calculate_priority(finding(**base))
    demonstrated = calculate_priority(
        finding(**base, threat={"exploit_demonstrated": True})
    )

    assert theoretical.priority.value == "MEDIUM"
    assert demonstrated.priority.value == "HIGH"
    likelihood = next(f for f in demonstrated.factors if f.name == "exploitation_likelihood")
    assert likelihood.value == 0.75
    assert not any("BOD 22-01" in reason for reason in demonstrated.reasons)


def test_demonstration_never_lowers_a_higher_epss_band():
    result = calculate_priority(
        finding(threat={"exploit_demonstrated": True, "epss_score": 0.9, "kev_listed": False})
    )
    likelihood = next(f for f in result.factors if f.name == "exploitation_likelihood")
    assert likelihood.value == 0.9


def test_low_web_finding_without_cvss_is_not_inflated_by_defaults():
    # Before 2.1, every finding without CVSS used the 0.5 default.
    result = calculate_priority(
        finding(vulnerability={"reported_severity": "LOW"}, asset={"internet_facing": True})
    )
    assert result.priority.value == "LOW"
    assert result.astra_score < 50


def test_adapter_carries_report_severity_and_exploitation():
    parsed = extract_findings(CONSULTANCY_REPORT)
    canonical = finding_to_canonical(parsed, source_document="r.pdf")
    sqli = next(f for f in canonical if f.title.startswith("SQL Injection"))

    assert sqli.vulnerability.reported_severity == "CRITICAL"
    assert sqli.threat.exploit_demonstrated is True
    assert sqli.asset.internet_facing is True


# ============================================================
# Re-uploading a report
# ============================================================

@pytest.fixture
def repository(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "extraction.db")
    initialize_database()
    return FindingRepository()


def test_reupload_updates_the_existing_finding(repository):
    parsed = extract_findings(CONSULTANCY_REPORT)
    first = finding_to_canonical(parsed, source_document="r.pdf")
    for item in first:
        item.assessment = calculate_priority(item)
        repository.save(item)

    reviewed = first[0]
    repository.update_review(reviewed.finding_id, decision=AnalystDecision.ACCEPT, notes="ok")

    second = finding_to_canonical(extract_findings(CONSULTANCY_REPORT), source_document="r.pdf")
    index = repository.index_by_fingerprint()
    for item in second:
        match = index.get(finding_fingerprint(item))
        assert match is not None
        carry_over_history(match, item)
        item.assessment = calculate_priority(item)
        repository.save(item)

    stored = repository.list_all()
    assert len(stored) == len(first)
    kept = next(f for f in stored if f.finding_id == reviewed.finding_id)
    assert kept.analyst_review.status.value == "reviewed"
    # Report-derived inputs survive the database round trip.
    sqli = next(f for f in stored if f.title.startswith("SQL Injection"))
    assert sqli.vulnerability.reported_severity == "CRITICAL"
    assert sqli.threat.exploit_demonstrated is True


def test_manual_findings_have_no_report_fingerprint():
    assert finding_fingerprint(finding(title="x")) is None


# ============================================================
# PDF text and OCR
# ============================================================

def test_ocr_boxes_are_rebuilt_into_reading_order():
    boxes = [
        [[[300, 10], [400, 10], [400, 30], [300, 30]], "Critical", 0.95],
        [[[10, 12], [200, 12], [200, 32], [10, 32]], "CVE-2021-44228", 0.97],
        [[[10, 60], [200, 60], [200, 80], [10, 80]], "Host: 10.0.0.5", 0.9],
        [[[10, 90], [200, 90], [200, 110], [10, 110]], "noise", 0.2],
    ]
    assert pdf_service._lines_from_boxes(boxes) == (
        "CVE-2021-44228  Critical\nHost: 10.0.0.5"
    )


def test_clean_text_normalises_dashes_and_ligatures():
    assert pdf_service.clean_text("CVE‑2021‑44228 conﬁg") == (
        "CVE-2021-44228 config"
    )


def test_scanned_pdf_is_read_with_ocr(tmp_path):
    if not pdf_service.ocr_status()["available"]:
        pytest.skip("No OCR engine installed")

    from PIL import Image, ImageDraw, ImageFont

    try:
        font = ImageFont.truetype("arial.ttf", 34)
    except OSError:
        font = ImageFont.load_default(size=34)

    image = Image.new("RGB", (1400, 400), "white")
    draw = ImageDraw.Draw(image)
    draw.text((60, 60), "Finding 1: SQL Injection", fill="black", font=font)
    draw.text((60, 140), "Severity: Critical", fill="black", font=font)
    draw.text((60, 220), "CVE-2021-44228 on 10.20.30.40", fill="black", font=font)
    path = tmp_path / "scan.pdf"
    image.save(path, resolution=200)

    document = pdf_service.extract_pdf_document(str(path))

    assert document["ocr_pages"] == [1]
    assert "CVE-2021-44228" in document["text"]
    result = extract_findings(document["text"])
    assert result["findings"][0]["severity"] == "CRITICAL"
    assert result["findings"][0]["asset_ips"] == ["10.20.30.40"]


def test_a_line_starting_with_a_cve_does_not_end_the_description():
    text = """\
Finding 1: Outdated Apache
Severity: High
Description: Apache 2.4.49 is affected by CVE-2021-41773 and
CVE-2021-42013 (path traversal).
Recommendation - Upgrade to 2.4.51.
"""
    finding = extract_findings(text)["findings"][0]
    assert finding["description"].endswith("CVE-2021-42013 (path traversal).")
    assert finding["remediation"] == "Upgrade to 2.4.51."


def test_a_declared_finding_is_kept_even_without_ratings():
    text = """\
Finding 1: Default admin password
Severity: High
Host: 10.0.0.5

Finding 2: Verbose error messages
The application shows stack traces when an invalid ID is sent to /api/orders.
Recommendation: show a generic error page.
"""
    titles = [f["title"] for f in extract_findings(text)["findings"]]
    assert titles == ["Default admin password", "Verbose error messages"]


def test_numbered_sections_still_need_finding_evidence():
    text = """\
1. Introduction
This report describes the assessment carried out for the client in October.
2. Weak TLS Configuration
Severity: Low
Host: 10.0.0.9
"""
    assert [f["title"] for f in extract_findings(text)["findings"]] == ["Weak TLS Configuration"]


def test_a_heading_wrapped_onto_two_lines_is_joined():
    text = """\
Finding 5: Jenkins Console Exposed with Default Credentials (Jenkins
2.150)
Severity
HIGH
https://ci.globex.example:8080
Description
The server is reachable from
the internet and accepts the default administrator credentials.
"""
    finding = extract_findings(text)["findings"][0]
    assert finding["title"] == "Jenkins Console Exposed with Default Credentials (Jenkins 2.150)"
    assert finding["description"].startswith("The server is reachable")
    # The phrase is split across lines in the PDF.
    assert finding["exposure"] == "EXTERNAL"


def test_a_host_on_its_own_line_is_the_affected_asset():
    text = """\
Finding 4: Apache Log4j Vulnerable Version in Use (Log4j 2.14.1)
Severity
CRITICAL
api.globex.example (internal service: order-processing)
Description
The order-processing API bundles Log4j 2.14.1.
"""
    finding = extract_findings(text)["findings"][0]
    assert finding["hostnames"] == ["api.globex.example"]
    assert finding["exposure"] == "INTERNAL"


def test_a_sentence_is_not_mistaken_for_a_host_line():
    text = """\
Finding 1: Weak TLS
Severity: Low
The server example.com supports TLS 1.0 for legacy clients.
"""
    assert extract_findings(text)["findings"][0]["hostnames"] == []
