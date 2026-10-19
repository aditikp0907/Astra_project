"""Native exports of VAPT tools: Nessus, OpenVAS, Burp, ZAP, Nuclei, Nmap, CSV."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app.main as main
from app import security
from app.importers.scanners import ImportFormatError, detect_format, import_scan
from app.persistence import database
from app.persistence.schema import initialize_database

SAMPLES = Path(__file__).resolve().parents[1] / "data" / "samples" / "tool_exports"


def sample(name: str) -> bytes:
    return (SAMPLES / name).read_bytes()


@pytest.mark.parametrize(
    "name, tool",
    [
        ("nessus_sample.nessus", "nessus"),
        ("openvas_sample.xml", "openvas"),
        ("burp_sample.xml", "burp"),
        ("zap_sample.json", "zap"),
        ("nuclei_sample.jsonl", "nuclei"),
        ("nmap_sample.xml", "nmap"),
        ("qualys_sample.csv", "csv"),
    ],
)
def test_format_is_recognised_from_content(name, tool):
    assert detect_format(sample(name)) == tool


def test_nessus_keeps_tool_values_and_drops_informational():
    result = import_scan(sample("nessus_sample.nessus"))
    by_title = {f["title"]: f for f in result["findings"]}
    assert len(by_title) == 3  # "Nessus Scan Information" (severity 0) left out
    apache = by_title["Apache 2.4.49 < 2.4.51 Path Traversal"]
    assert apache["severity"] == "CRITICAL"
    assert apache["cves"] == ["CVE-2021-41773", "CVE-2021-42013"]
    assert apache["cwes"] == ["CWE-22"]
    assert apache["cvss_scores"] == ["9.8"]
    assert apache["cvss_vector"].startswith("CVSS:3.0/")
    assert apache["asset_ips"] == ["10.20.0.15"]
    assert apache["hostnames"] == ["web01.corp.example"]
    assert apache["ports"] == [80]
    assert apache["exploitation_demonstrated"] is True  # exploited_by_malware
    assert apache["exposure"] is None  # scanners do not say; never guessed
    assert result["warnings"] and "informational" in result["warnings"][0]


def test_informational_items_can_be_kept():
    result = import_scan(sample("nessus_sample.nessus"), include_informational=True)
    assert any(f["severity"] == "INFO" for f in result["findings"])


def test_openvas_reads_refs_tags_and_threat():
    [finding] = import_scan(sample("openvas_sample.xml"))["findings"]
    assert finding["severity"] == "HIGH"
    assert finding["cves"] == ["CVE-2024-6387"]
    assert finding["cvss_scores"] == ["8.1"]
    assert finding["cvss_vector"].startswith("CVSS:3.1/")
    assert finding["ports"] == [22]
    assert finding["remediation"] == "Update to version 9.8p1 or later."
    assert "race condition" in finding["description"]


def test_burp_strips_html_and_reads_cwe():
    [finding] = import_scan(sample("burp_sample.xml"))["findings"]
    assert finding["severity"] == "HIGH"
    assert finding["cwes"] == ["CWE-89"]
    assert finding["urls"] == ["https://shop.example.com/products"]
    assert "<p>" not in finding["description"]
    assert finding["exploitation_demonstrated"] is True  # "We were able to extract"
    assert finding["tool_confidence"] == "Certain"


def test_zap_json_and_xml_agree():
    findings = import_scan(sample("zap_sample.json"))["findings"]
    xss = next(f for f in findings if "Cross Site Scripting" in f["title"])
    assert xss["severity"] == "HIGH"
    assert xss["cwes"] == ["CWE-79"]
    assert xss["hostnames"] == ["portal.example.com"]
    assert xss["ports"] == [443]

    xml = b"""<?xml version="1.0"?><OWASPZAPReport version="2.16.0">
    <site name="https://portal.example.com" host="portal.example.com" port="443" ssl="true"><alerts>
    <alertitem><pluginid>40012</pluginid><alert>Cross Site Scripting (Reflected)</alert>
    <riskcode>3</riskcode><desc>&lt;p&gt;XSS&lt;/p&gt;</desc><cweid>79</cweid>
    <instances><instance><uri>https://portal.example.com/search</uri></instance></instances>
    </alertitem></alerts></site></OWASPZAPReport>"""
    [from_xml] = import_scan(xml)["findings"]
    assert (from_xml["severity"], from_xml["cwes"], from_xml["ports"]) == ("HIGH", ["CWE-79"], [443])
    assert from_xml["description"] == "XSS"


def test_nuclei_classification():
    findings = import_scan(sample("nuclei_sample.jsonl"))["findings"]
    confluence = findings[0]
    assert confluence["severity"] == "CRITICAL"
    assert confluence["cves"] == ["CVE-2023-22515"]
    assert confluence["cwes"] == ["CWE-284"]
    assert confluence["asset_ips"] == ["203.0.113.25"]
    assert confluence["urls"] == ["https://wiki.example.com/server-info.action"]
    assert len(findings) == 2  # tech-detect (info) left out


def test_nuclei_json_array_is_accepted():
    lines = sample("nuclei_sample.jsonl").decode().strip().splitlines()
    array = ("[" + ",".join(lines) + "]").encode()
    assert len(import_scan(array)["findings"]) == 2


def test_nmap_turns_versioned_services_into_findings():
    findings = import_scan(sample("nmap_sample.xml"))["findings"]
    products = {(f["product"], f["version"], f["ports"][0]) for f in findings}
    assert ("Apache httpd", "2.4.49", 80) in products
    assert ("OpenSSH", "7.4", 22) in products
    assert ("Redis key-value store", "4.0.9", 6379) in products
    # Closed ports and services without a version are not findings.
    assert all(f["ports"][0] not in (3306, 9100) for f in findings)
    # Nmap rates nothing; NVD's CVEs for the version decide the score.
    assert all(f["severity"] is None for f in findings)


def test_qualys_csv_with_preamble_and_1_to_5_scale():
    findings = import_scan(sample("qualys_sample.csv"))["findings"]
    by_title = {f["title"]: f for f in findings}
    assert by_title["Apache HTTP Server Path Traversal"]["severity"] == "CRITICAL"
    assert by_title["Apache HTTP Server Path Traversal"]["cves"] == ["CVE-2021-41773", "CVE-2021-42013"]
    assert by_title["Microsoft Windows Security Update (KB5005573)"]["severity"] == "HIGH"
    assert "Host Scan Time" not in by_title  # severity 1 = informational


def test_nessus_csv_rows_per_cve_are_merged():
    csv_text = (
        "Plugin ID,CVE,CVSS v3.0 Base Score,Risk,Host,Protocol,Port,Name,Synopsis,Description,Solution\n"
        "156860,CVE-2021-44228,10.0,Critical,10.0.0.5,tcp,8080,Log4Shell,s,d,Upgrade\n"
        "156860,CVE-2021-45046,10.0,Critical,10.0.0.5,tcp,8080,Log4Shell,s,d,Upgrade\n"
        "156860,CVE-2021-44228,10.0,Critical,10.0.0.6,tcp,8080,Log4Shell,s,d,Upgrade\n"
    ).encode()
    findings = import_scan(csv_text)["findings"]
    assert len(findings) == 2  # one per host
    assert findings[0]["cves"] == ["CVE-2021-44228", "CVE-2021-45046"]
    assert findings[0]["severity"] == "CRITICAL"


def test_xml_entities_are_refused():
    bomb = b"""<?xml version="1.0"?>
<!DOCTYPE issues [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;">]>
<issues><issue><name>&b;</name><severity>High</severity></issue></issues>"""
    assert detect_format(bomb) is None
    with pytest.raises(ImportFormatError):
        import_scan(bomb)


def test_unrecognised_file_is_refused():
    with pytest.raises(ImportFormatError):
        import_scan(b'{"hello": "world"}')
    assert detect_format(b"just some text") is None


# ------------------------------------------------------------ upload endpoint

@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "imports.db")
    initialize_database()
    monkeypatch.setattr(security, "_rate_limiter", security._RateLimiter())

    def no_pdf(path):  # a tool export must never reach the PDF reader
        raise AssertionError("PDF reader called for a tool export")

    monkeypatch.setattr(main, "extract_pdf_document", no_pdf)

    async def no_assessment_network(finding):
        from app.persistence.repository import FindingRepository
        from app.reasoning.engine import calculate_priority

        finding.assessment = calculate_priority(finding)
        FindingRepository().save(finding)
        return finding, []

    monkeypatch.setattr(main, "assess_canonical_finding", no_assessment_network)
    before = set((main.Path(main.__file__).resolve().parents[1] / "data" / "uploads").glob("*"))
    yield TestClient(main.app, raise_server_exceptions=False)
    for path in set((main.Path(main.__file__).resolve().parents[1] / "data" / "uploads").glob("*")) - before:
        path.unlink()


def post(client, name: str, content: bytes):
    return client.post(
        "/api/documents/upload",
        files={"file": (name, content, "application/octet-stream")},
        data={"organisation": "Contoso", "uploaded_by": "Analyst"},
        headers={"Origin": "http://localhost:5173"},
    )


def test_upload_accepts_a_nessus_export(client):
    response = post(client, "internal.nessus", sample("nessus_sample.nessus"))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["extraction_method"] == "import"
    assert body["source_tool"] == "Nessus"
    assert body["findings_found"] == 3
    finding = body["findings"][0]["finding"]
    assert finding["raw_fields"]["source_tool"] == "Nessus"
    assert finding["raw_fields"]["organisation"] == "Contoso"
    uploads = client.get("/api/uploads").json()["uploads"]
    assert uploads[0]["extraction_method"] == "import"


def test_reuploading_an_export_updates_instead_of_duplicating(client):
    post(client, "scan.json", sample("zap_sample.json"))
    second = post(client, "scan.json", sample("zap_sample.json")).json()
    assert second["updated_existing"] == second["findings_found"] == 2


def test_upload_refuses_unknown_content(client):
    response = post(client, "notes.json", b'{"hello": "world"}')
    assert response.status_code == 400
    response = post(client, "report.docx", b"PK\x03\x04")
    assert response.status_code == 400


# ------------------------------------------------- scanner reports as PDF text

from app.extraction.finding_parser import extract_findings  # noqa: E402

NESSUS_PDF_TEXT = """Vulnerabilities by Host
10.20.0.15
1 0 1 0 2
CRITICAL HIGH MEDIUM LOW INFO

153584 - Apache 2.4.49 < 2.4.51 Path Traversal
Synopsis
The remote web server is affected by a path traversal vulnerability.
Solution
Upgrade to Apache version 2.4.51 or later.
Risk Factor
Critical
Plugin Output
tcp/80/www

104743 - TLS Version 1.0 Protocol Detection
Synopsis
The remote service accepts TLS 1.0.
Solution
Disable TLS 1.0.
Risk Factor
Medium
Plugin Output
tcp/443/www

10.20.0.31
0 1 0 0 0
CRITICAL HIGH MEDIUM LOW INFO

156860 - Apache Log4j 2.x < 2.16.0 RCE
Synopsis
Log4j RCE.
Solution
Upgrade to 2.17.1.
Risk Factor
High
References
CVE CVE-2021-44228
Plugin Output
tcp/8080/www
"""


def test_nessus_pdf_text_splits_per_plugin_and_host():
    findings = extract_findings(NESSUS_PDF_TEXT)["findings"]
    rows = [(f["title"], f["severity"], f["asset_ips"], f["ports"]) for f in findings]
    assert rows == [
        ("Apache 2.4.49 < 2.4.51 Path Traversal", "CRITICAL", ["10.20.0.15"], [80]),
        ("TLS Version 1.0 Protocol Detection", "MEDIUM", ["10.20.0.15"], [443]),
        # The second host's header must not leak into the first host's findings.
        ("Apache Log4j 2.x < 2.16.0 RCE", "HIGH", ["10.20.0.31"], [8080]),
    ]
    assert findings[0]["remediation"] == "Upgrade to Apache version 2.4.51 or later."
    assert findings[0]["description"].startswith("The remote web server")
    assert findings[2]["cves"] == ["CVE-2021-44228"]


def test_burp_pdf_text_uses_issue_sections():
    text = (
        "1. SQL injection\nSummary\nSeverity: High\nConfidence: Certain\n"
        "Host: https://shop.example.com\nPath: /products\nIssue detail\n"
        "The category parameter appears to be vulnerable to SQL injection attacks.\n"
        "Issue background\nSQL injection arises when data is used unsafely.\n"
        "Issue remediation\nUse parameterized queries.\n"
        "Vulnerability classifications\nCWE-89\n"
    )
    [finding] = extract_findings(text)["findings"]
    assert finding["severity"] == "HIGH"
    assert finding["description"].startswith("The category parameter")
    assert finding["remediation"] == "Use parameterized queries."
    assert finding["cwes"] == ["CWE-89"]


def test_same_issue_on_different_hosts_stays_separate():
    text = "".join(
        f"Finding {n}: Apache Log4j RCE (Log4Shell)\nSeverity: Critical\nCVE: CVE-2021-44228\nAffected host: 10.0.0.{n}\n\n"
        for n in range(1, 6)
    )
    # A summary row (no host) and a repeated detail section still merge.
    text = "Finding 0: Apache Log4j RCE (Log4Shell)\nSeverity: Critical\n\n" + text
    text += "Finding 9: Apache Log4j RCE (Log4Shell)\nSeverity: Critical\nAffected host: 10.0.0.3\nRecommendation: Upgrade.\n"
    findings = extract_findings(text)["findings"]
    assert sorted(f["asset_ips"][0] for f in findings) == [f"10.0.0.{n}" for n in range(1, 6)]


def test_cookie_findings_are_not_classified_as_xss():
    from app.knowledge.weakness import classify

    assert classify("Cookies attributes missing", "this can help XSS and CSRF attacks")["cwe_id"] == "CWE-1004"
    assert classify("Session Not Invalidated After Logout")["cwe_id"] == "CWE-613"
    assert classify("Weak Account Lockout Policy")["cwe_id"] == "CWE-307"


# A generic layout: numbered findings, a Risk/Impact/Exploitability box
# (sometimes read out of order by OCR), numbered test-case lists, a scope
# table before a severity summary, and "Confidential Ver x.y N" footers.
RATING_BOX_REPORT = """Scope
Web server 192.0.2.40
Firewall 192.0.2.1
2.1 Summary
Critical High Medium Low Informational
01 01 01 01 01
4 Findings for the web portal
4.1 Insecure Password Reset
Risk Critical Impact High
Exploitability Easy
Test case executed
12.Test password reset flow
30 Test token reuse
Description
The reset token can be reused to take over accounts. Confidential Ver 2.3 9
Affected components
https://portal.example.org/reset
Reference
1 POST /reset HTTP/1.1
User-Agent: Mozilla/5.0 Chrome/140.0.0.0 Safari/537.36
Recommendation
Make reset tokens single-use and short-lived.
4.2 Session Timeout Too Long
Risk High Impact High
Exploitability Easy
Test case executed
41. Check session timeout
Description
Sessions stay valid for days.
Affected components
https://portal.example.org/
Recommendation
Expire idle sessions after 15 minutes.
4.3 Missing CSRF Protection
Medium Impact Medium
Risk Exploitability Moderate
Test case executed
22. Test for CSRF
Description
Forms carry no anti-CSRF token.
Affected components
https://portal.example.org/profile
Recommendation
Add anti-CSRF tokens.
4.4 Cookies attributes missing
Risk Impact Low
Low Exploitability Moderate
Test case executed
19 Test cookie flags
Description
Cookies lack Secure and HttpOnly; this can help XSS and CSRF attacks.
Affected components
https://portal.example.org/
Recommendation
Set Secure, HttpOnly and SameSite.
5 Findings for the network
5.1 Host Fingerprinting Possible
Impact Informative
Risk Informative Exploitability Easy
Test case executed
3.Fingerprint the host
Description
The operating system can be identified remotely.
Affected component
192.0.2.41
Recommendation
Reduce banner details.
Risk Impact Low
Low Exploitability Moderate
Risk High Impact High
Exploitability Easy
Risk High Impact High
Exploitability Easy
"""


def test_report_with_rating_boxes_and_test_case_lists():
    findings = extract_findings(RATING_BOX_REPORT)["findings"]
    rows = {f["title"]: f for f in findings}
    assert list(rows) == [
        "Insecure Password Reset", "Session Timeout Too Long", "Missing CSRF Protection",
        "Cookies attributes missing", "Host Fingerprinting Possible",
    ]
    assert [f["severity"] for f in findings] == ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    # The affected host, not the scope table, a user-agent version or a footer.
    assert rows["Host Fingerprinting Possible"]["asset_ips"] == ["192.0.2.41"]
    assert rows["Insecure Password Reset"]["asset_ips"] == []
    assert rows["Insecure Password Reset"]["hostnames"] == ["portal.example.org"]
    assert "Confidential Ver" not in rows["Insecure Password Reset"]["description"]
