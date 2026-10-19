"""CERT-In vulnerability notes: parsing, lookup and their effect on a finding."""

import asyncio

from app.domain.models.canonical_finding import CanonicalFinding, VulnerabilityContext
from app.enrichment import certin
from app.reasoning.engine import calculate_priority
from app.remediation.ssvc import decide

NOTE_PAGE = """<html><body><table><tr><td>
CIVN-2026-0452</td></tr><tr><td>Remote Code Execution Vulnerability in Example Gateway</td></tr>
<tr><td>Original Issue Date:September 30, 2026</td></tr>
<tr><td>Severity Rating: CRITICAL</td></tr>
<tr><td>Software Affected Example Gateway versions prior to 9.1</td></tr>
<tr><td>Overview A vulnerability has been reported.</td></tr>
<tr><td>Note: CVE-2026-11111 is being actively exploited in the wild.</td></tr>
<tr><td>Solution Apply appropriate updates as mentioned by the vendor: https://vendor.example/advisory</td></tr>
<tr><td>Vendor Information Example https://vendor.example</td></tr>
<tr><td>CVE Name CVE-2026-11111 CVE-2026-22222</td></tr>
</table></body></html>"""


def use_notes(monkeypatch, notes: dict):
    monkeypatch.setenv("ASTRA_CERTIN", "on")
    monkeypatch.setitem(certin._state, "notes", notes)
    monkeypatch.setitem(certin._state, "loaded", True)
    certin._reindex()


def test_note_is_parsed_with_the_exploited_cve_only():
    note = certin.parse_note("CIVN-2026-0452", NOTE_PAGE)
    assert note["severity"] == "CRITICAL"
    assert note["date"] == "2026-09-30"
    assert note["cves"] == ["CVE-2026-11111", "CVE-2026-22222"]
    assert note["exploited_cves"] == ["CVE-2026-11111"]
    assert note["title"].startswith("Remote Code Execution")
    assert note["solution"].startswith("Apply appropriate updates")


def test_unnamed_exploitation_applies_to_every_cve_in_the_note():
    page = NOTE_PAGE.replace("Note: CVE-2026-11111 is being actively exploited in the wild.", "Note: This vulnerability is being actively exploited in the wild.")
    assert certin.parse_note("CIVN-2026-0452", page)["exploited_cves"] == ["CVE-2026-11111", "CVE-2026-22222"]


def test_missing_note_page():
    assert certin.parse_note("CIVN-2026-9999", "<html>No record</html>") is None


def test_lookup_and_effect_on_score_and_ssvc(monkeypatch):
    use_notes(monkeypatch, {"CIVN-2026-0452": certin.parse_note("CIVN-2026-0452", NOTE_PAGE)})
    hit = certin.lookup("cve-2026-11111")
    assert hit["code"] == "CIVN-2026-0452" and hit["exploited"] is True and hit["severity"] == "CRITICAL"
    assert certin.lookup("CVE-2026-22222")["exploited"] is False
    assert certin.lookup("CVE-1999-0001") is None

    finding = CanonicalFinding(finding_id="C-1", title="Gateway RCE", vulnerability=VulnerabilityContext(cve_id="CVE-2026-11111", reported_severity="MEDIUM"))
    finding.raw_fields["certin"] = hit
    finding.threat.exploited_in_wild = True
    assessment = calculate_priority(finding)
    assert assessment.priority.value == "HIGH"
    assert any("CERT-In (CIVN-2026-0452)" in r for r in assessment.reasons)
    exploitation = next(i for i in decide(finding)["inputs"] if i["key"] == "exploitation")
    assert exploitation["value"] == "active" and "CIVN-2026-0452" in exploitation["why"]


def test_enrichment_adds_certin_without_network(monkeypatch):
    from app.intelligence.enrichment import service

    use_notes(monkeypatch, {"CIVN-2026-0452": certin.parse_note("CIVN-2026-0452", NOTE_PAGE)})

    async def no_network(*_args, **_kwargs):
        raise service.AstraError(code=service.AstraErrorCode.SOURCE_UNAVAILABLE, message="offline", source="test")

    monkeypatch.setattr(service, "get_cve", no_network)
    monkeypatch.setattr(service, "get_epss", no_network)
    monkeypatch.setattr(service, "get_kev", no_network)
    finding = CanonicalFinding(finding_id="C-2", title="Gateway RCE", vulnerability=VulnerabilityContext(cve_id="CVE-2026-11111"))
    enriched, _errors = asyncio.run(service.enrich_canonical_finding(finding))
    assert enriched.raw_fields["certin"]["code"] == "CIVN-2026-0452"
    assert enriched.threat.exploited_in_wild is True
    assert any(p.source == "CERT_IN" for p in enriched.intelligence_provenance)

