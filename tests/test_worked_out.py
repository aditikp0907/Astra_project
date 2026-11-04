"""What ASTRA works out beyond the report: CWE, version CVEs, ATT&CK."""

import asyncio

import pytest

import app.intelligence.enrichment.service as enrichment
from app.domain.models.canonical_finding import (
    AssetContext,
    CanonicalFinding,
    VulnerabilityContext,
)
from app.enrichment.version_cves import detect_products
from app.intelligence.pipeline.service import add_inferred_weakness
from app.knowledge.attack_mapping import suggest
from app.knowledge.weakness import classify
from app.reasoning.engine import calculate_priority


def finding(title, description=None, cve=None, cwe=None, raw=None):
    return CanonicalFinding(
        finding_id="T",
        title=title,
        description=description,
        vulnerability=VulnerabilityContext(cve_id=cve, cwe_id=cwe),
        asset=AssetContext(internet_facing=True),
        source_name="VAPT_REPORT",
        raw_fields=raw or {},
    )


# ============================================================
# Weakness type from the finding's words
# ============================================================

@pytest.mark.parametrize(
    "title, cwe",
    [
        ("SQL injection in search page", "CWE-89"),
        ("Stored Cross-Site Scripting in reviews", "CWE-79"),
        ("Default credentials on Jenkins", "CWE-1392"),
        ("Insecure Direct Object Reference in orders API", "CWE-639"),
        ("Outdated JavaScript library", "CWE-1104"),
        ("SMB Signing Not Required", "CWE-294"),
        ("TLS 1.0 Supported", "CWE-326"),
        ("Verbose error messages", "CWE-200"),
    ],
)
def test_weakness_is_read_from_the_title(title, cwe):
    assert classify(title)["cwe_id"] == cwe


def test_unknown_weakness_stays_unknown():
    assert classify("Finding about the reception desk") is None


def test_inferred_cwe_never_replaces_a_known_one():
    item = finding("SQL injection in search", cwe="CWE-943")
    add_inferred_weakness(item)
    assert item.vulnerability.cwe_id == "CWE-943"
    assert "cwe_source" not in item.raw_fields

    item = finding("SQL injection in search")
    add_inferred_weakness(item)
    assert item.vulnerability.cwe_id == "CWE-89"
    assert item.raw_fields["cwe_source"] == "inferred from the finding title"


# ============================================================
# Product versions
# ============================================================

@pytest.mark.parametrize(
    "text, expected",
    [
        ("The server banner shows Apache 2.4.49.", ("Apache HTTP Server", "2.4.49")),
        ("Server: Apache/2.4.29 (Ubuntu)", ("Apache HTTP Server", "2.4.29")),
        ("OpenSSH 7.4p1 is running", ("OpenSSH", "7.4")),
        ("The site loads jQuery 1.8.3", ("jQuery", "1.8.3")),
        ("Apache Tomcat 9.0.30 manager exposed", ("Apache Tomcat", "9.0.30")),
        ("Log4j version 2.14.1 in use", ("Apache Log4j", "2.14.1")),
        ("Powered by Atlassian Confluence 7.13.0", ("Atlassian Confluence", "7.13.0")),
        ("Confluence Server 7.4.17 on the wiki", ("Atlassian Confluence", "7.4.17")),
    ],
)
def test_products_and_versions_are_recognised(text, expected):
    product = detect_products(text)[0]
    assert (product["name"], product["version"]) == expected


def test_a_product_without_a_version_is_not_matched():
    assert detect_products("The Apache team said the version is old") == []


# ============================================================
# Version-matched CVEs
# ============================================================

@pytest.fixture
def feeds(monkeypatch):
    async def cves_for_version(cpe):
        assert cpe == "cpe:2.3:a:apache:http_server:2.4.49"
        return [
            {"cve_id": "CVE-2021-44224", "cvss_score": 8.2},
            {"cve_id": "CVE-2021-41773", "cvss_score": 7.5},
            {"cve_id": "CVE-2022-22720", "cvss_score": 9.8},
        ]

    async def catalog():
        return {"by_cve": {"CVE-2021-41773": {}}}

    async def epss(cves):
        return {
            "CVE-2021-44224": {"epss_score": 0.2},
            "CVE-2021-41773": {"epss_score": 0.99},
            "CVE-2022-22720": {"epss_score": 0.05},
        }, []

    monkeypatch.setattr(enrichment, "cves_for_version", cves_for_version)
    monkeypatch.setattr(enrichment, "fetch_kev_catalog", catalog)
    monkeypatch.setattr(enrichment, "get_epss_batch", epss)


def test_an_outdated_version_is_scored_on_its_strongest_cve(feeds):
    item = finding("Outdated web server", "The server banner shows Apache 2.4.49.")
    errors = asyncio.run(enrichment.match_version_cves(item))

    assert errors == []
    # Actively exploited beats a higher CVSS score.
    assert item.vulnerability.cve_id == "CVE-2021-41773"
    assert item.raw_fields["cve_source"] == "version_match"
    assert item.raw_fields["version_match"]["kev_count"] == 1
    assert item.raw_fields["version_match"]["scored"] is True
    assert [c["cve_id"] for c in item.raw_fields["related_cves"]][0] == "CVE-2021-41773"
    assert item.requires_review is True


def test_another_weakness_keeps_its_subject(feeds):
    # Default credentials on a server that also runs an old Apache.
    item = finding("Default credentials on the admin portal", "Apache 2.4.49 accepts admin/admin.")
    asyncio.run(enrichment.match_version_cves(item))

    assert item.vulnerability.cve_id is None
    assert item.raw_fields["version_match"]["scored"] is False
    assert item.raw_fields["version_match"]["top_cves"][0]["cve_id"] == "CVE-2021-41773"


def test_version_matches_lower_confidence_and_say_so():
    base = dict(cve="CVE-2021-41773")
    named = finding("Outdated web server", **base)
    matched = finding(
        "Outdated web server",
        raw={"cve_source": "version_match", "version_match": {"product": "Apache HTTP Server", "version": "2.4.49"}},
        **base,
    )
    for item in (named, matched):
        item.vulnerability.cvss_score = 7.5
        item.threat.epss_score = 0.99
        item.threat.kev_listed = True

    plain = calculate_priority(named)
    inferred = calculate_priority(matched)
    assert inferred.priority == plain.priority
    assert inferred.confidence < plain.confidence
    assert any("confirm the installed patch level" in reason for reason in inferred.reasons)


def test_nvd_outage_is_reported_not_fatal(monkeypatch):
    async def unreachable(cpe):
        raise ConnectionError("offline")

    monkeypatch.setattr(enrichment, "cves_for_version", unreachable)
    item = finding("Outdated web server", "Apache 2.4.49")
    errors = asyncio.run(enrichment.match_version_cves(item))
    assert item.vulnerability.cve_id is None
    assert errors and errors[0].source == "NVD"


# ============================================================
# ATT&CK techniques
# ============================================================

def test_a_mapped_cve_uses_mitre_ctid_mapping():
    techniques = suggest(finding("Log4Shell", cve="CVE-2021-44228"))
    assert techniques[0]["technique_id"] == "T1190"
    assert techniques[0]["basis"] == "cve"
    assert techniques[0]["name"] == "Exploit Public-Facing Application"
    assert "initial-access" in techniques[0]["tactics"]


def test_a_weakness_with_its_own_technique_uses_the_definition():
    techniques = suggest(finding("Default credentials on Jenkins", cwe="CWE-1392"))
    assert [(t["technique_id"], t["basis"]) for t in techniques] == [("T1078.001", "definition")]


def test_a_common_weakness_class_is_suggested_with_its_basis():
    techniques = suggest(finding("SQL injection in search page"))
    assert techniques and all(t["basis"] == "class" for t in techniques)
    assert techniques[0]["technique_id"] == "T1190"
    assert techniques[0]["class_cves"] >= 5


def test_no_technique_is_invented_for_vague_weaknesses():
    assert suggest(finding("Missing HTTP Security Headers")) == []
    assert suggest(finding("Something odd at reception")) == []


def test_techniques_do_not_change_the_score():
    plain = finding("SQL injection in search page")
    mapped = finding("SQL injection in search page")
    mapped.raw_fields["attack_mappings"] = suggest(mapped)
    assert calculate_priority(plain).astra_score == calculate_priority(mapped).astra_score
