"""Specific remediation plans and the risk treatment / crisis plan."""

from datetime import date

from app.domain.models.canonical_finding import (
    AssessmentContext,
    AssetContext,
    CanonicalFinding,
    ThreatContext,
    VulnerabilityContext,
)
from app.domain.models.enums import AstraPriority
from app.enrichment.cve_service import fixed_versions
from app.remediation.playbook import finding_plan, programme

TODAY = date(2026, 10, 18)


def finding(title, *, cve=None, cwe=None, priority="HIGH", kev=False, exploited=False, exposed=None,
            host="web01.example", ip="10.0.0.5", port=None, raw=None):
    return CanonicalFinding(
        finding_id=f"F-{abs(hash(title)) % 10**6}",
        title=title,
        vulnerability=VulnerabilityContext(cve_id=cve, cwe_id=cwe),
        asset=AssetContext(hostname=host, asset_ip=ip, port=port, internet_facing=exposed),
        threat=ThreatContext(kev_listed=kev, exploit_demonstrated=exploited),
        assessment=AssessmentContext(priority=AstraPriority(priority), astra_score=80),
        raw_fields=raw or {},
    )


def test_nvd_ranges_are_read_from_configurations():
    cve = {"configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:jquery:jquery:*:*:*:*:*:*:*:*", "versionStartIncluding": "1.0.3", "versionEndExcluding": "3.5.0"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "versionEndIncluding": "7.7"},
        {"vulnerable": False, "criteria": "cpe:2.3:o:debian:debian_linux:9.0:*:*:*:*:*:*:*"},
    ]}]}]}
    assert fixed_versions(cve) == [
        {"vendor": "jquery", "product": "jquery", "fixed_in": "3.5.0", "affected_to": None, "affected_from": "1.0.3"},
        {"vendor": "openbsd", "product": "openssh", "fixed_in": None, "affected_to": "7.7", "affected_from": None},
    ]


def test_outdated_component_names_the_exact_fixed_version():
    plan = finding_plan(finding(
        "Outdated Front-End Library (jQuery 1.8.3)", cve="CVE-2020-11023", cwe="CWE-79",
        raw={"version_match": {"product": "jQuery", "version": "1.8.3", "cpe": "cpe:2.3:a:jquery:jquery:1.8.3"},
             "fixed_versions": [{"vendor": "x", "product": "ssh", "fixed_in": "3.2.7"},
                                {"vendor": "jquery", "product": "jquery", "fixed_in": "3.5.0", "affected_from": "1.0.3"}]},
    ), TODAY)
    # The upgrade plan, not the XSS coding plan, and never another product's version.
    assert plan["fix"][0].startswith("Upgrade jQuery 1.8.3 on web01.example (10.0.0.5) to 3.5.0 or later")
    assert "3.2.7" not in " ".join(plan["fix"])
    assert "jQuery.fn.jquery" in plan["verify"][0]


def test_only_affected_up_to_is_known():
    plan = finding_plan(finding(
        "Outdated OpenSSH Service (OpenSSH 7.4p1)", cve="CVE-2018-15473",
        raw={"version_match": {"product": "OpenSSH", "version": "7.4", "cpe": "cpe:2.3:a:openbsd:openssh:7.4"},
             "fixed_versions": [{"vendor": "openbsd", "product": "openssh", "fixed_in": None, "affected_to": "7.7"}]},
    ), TODAY)
    assert "to a release newer than 7.7" in plan["fix"][0]


def test_no_version_is_invented():
    plan = finding_plan(finding(
        "Outdated Web Server (Apache 2.4.49)", cve="CVE-2021-41773",
        raw={"version_match": {"product": "Apache HTTP Server", "version": "2.4.49", "cpe": "cpe:2.3:a:apache:http_server:2.4.49"},
             # An older range only: not a fix for 2.4.49.
             "fixed_versions": [{"vendor": "apache", "product": "http_server", "fixed_in": "2.4.10"}]},
    ), TODAY)
    assert "find the first fixed version in the vendor's advisory for CVE-2021-41773" in plan["fix"][0]
    assert "2.4.10" not in plan["fix"][0]


def test_weakness_playbooks_are_concrete():
    sqli = finding_plan(finding("SQL Injection in Login", cwe="CWE-89", raw={"urls": ["https://shop.example/login"]}), TODAY)
    assert "parameterised query" in sqli["fix"][0] and "https://shop.example/login" in sqli["fix"][0]
    tls = finding_plan(finding("TLS 1.0 Supported", priority="LOW", port=443), TODAY)
    assert "ssl_protocols TLSv1.2 TLSv1.3;" in tls["fix"][1]
    assert "openssl s_client -connect 10.0.0.5:443 -tls1" in tls["verify"][0]
    smb = finding_plan(finding("Missing MS17-010", cve="CVE-2017-0144"), TODAY)
    assert "smb-vuln-ms17-010 10.0.0.5" in smb["verify"][0]


def test_deadlines():
    exploited = finding_plan(finding("SQL Injection", cwe="CWE-89", exploited=True, exposed=True), TODAY)
    assert (exploited["urgency"], exploited["deadline"]) == ("CRITICAL", "2026-10-20")
    medium = finding_plan(finding("Reflected XSS", cwe="CWE-79", priority="MEDIUM"), TODAY)
    assert medium["deadline"] == "2026-11-17"
    overdue = finding_plan(finding("Log4Shell", cve="CVE-2021-44228", kev=True, exposed=True,
                                   raw={"kev_due_date": "2021-12-24", "kev_required_action": "Apply updates."}), TODAY)
    assert overdue["deadline"] == "2026-10-18" and "has passed" in overdue["deadline_reason"]
    assert any(step.startswith("CISA's required action for CVE-2021-44228") for step in overdue["fix"])


def test_programme_waves_and_crisis():
    findings = [
        finding("Log4Shell", cve="CVE-2021-44228", kev=True, exposed=True, raw={"kev_due_date": "2021-12-24", "kev_ransomware": "Known"}),
        finding("Reflected XSS", cwe="CWE-79", priority="MEDIUM", host="portal.example", ip="10.0.0.6"),
        finding("TLS 1.0 Supported", priority="LOW", host="mail.example", ip="10.0.0.7"),
    ]
    plan = programme(findings, TODAY)
    assert [w["label"] for w in plan["waves"]] == ["Immediately", "This month", "This quarter"]
    assert plan["summary"] == {"findings": 3, "immediate": 1, "this_week": 0, "this_month": 1, "this_quarter": 1}
    [scenario] = plan["crisis"]["scenarios"]
    assert "CISA's Known Exploited" in scenario["why"] and "ransomware" in scenario["why"]
    assert scenario["contain"][0].startswith("Isolate web01.example (10.0.0.5)")
    assert any("6 hours" in step["do"] for step in plan["crisis"]["timeline"])


# ------------------------------------------------------------ decision plan

from app.reasoning.engine import calculate_priority  # noqa: E402
from app.remediation.strategy import decision_plan  # noqa: E402


def reported(title, severity, cwe, host="10.0.0.5", **asset):
    f = CanonicalFinding(
        finding_id=f"R-{abs(hash((title, host))) % 10**6}",
        title=title,
        vulnerability=VulnerabilityContext(reported_severity=severity, cwe_id=cwe),
        asset=AssetContext(asset_ip=host, **asset),
        raw_fields={"asset_ips": [host]},
    )
    f.assessment = calculate_priority(f)
    return f


def test_missing_evidence_never_lowers_the_testers_rating():
    critical = reported("Authentication Bypass", "CRITICAL", "CWE-287")
    assert critical.assessment.priority.value == "HIGH"
    assert any("Kept at the testers' rating" in r for r in critical.assessment.reasons)
    # Evidence of higher risk keeps it at least there...
    exposed = reported("Authentication Bypass", "CRITICAL", "CWE-287", internet_facing=True)
    assert exposed.assessment.priority.value == "HIGH"
    # ...evidence of lower risk may lower it.
    internal = reported("Authentication Bypass", "CRITICAL", "CWE-287", internet_facing=False, criticality="LOW")
    assert internal.assessment.priority.value != "HIGH"
    assert reported("Weak Password Policy", "MEDIUM", "CWE-521").assessment.priority.value == "MEDIUM"


def test_findings_become_sequenced_actions_with_chains_and_questions():
    findings = [
        reported("Authentication Bypass", "CRITICAL", "CWE-287"),
        reported("Account Validation Bypass", "CRITICAL", "CWE-862"),
        reported("User Enumeration", "MEDIUM", "CWE-204"),
        reported("Weak Password Policy", "MEDIUM", "CWE-521"),
        reported("Session Fixation", "MEDIUM", "CWE-384"),
        reported("Session Not Invalidated After Logout", "HIGH", "CWE-613"),
        reported("TLS 1.0 Enabled", "LOW", "CWE-326", host="10.0.0.9"),
    ]
    plans = {f.finding_id: finding_plan(f, TODAY) for f in findings}
    plan = decision_plan(findings, plans)

    titles = [a["title"] for a in plan["actions"]]
    assert "Fix session management" in titles  # two session findings, one action
    session = next(a for a in plan["actions"] if a["title"] == "Fix session management")
    assert len(session["findings"]) == 2
    assert plan["actions"][-1]["residual_percent"] == 0
    assert [a["order"] for a in plan["actions"]] == list(range(1, len(titles) + 1))
    # High actions come before medium and low ones.
    urgencies = [a["urgency"] for a in plan["actions"]]
    assert urgencies == sorted(urgencies, key=["CRITICAL", "HIGH", "MEDIUM", "LOW"].index)

    chains = {c["name"]: c for c in plan["chains"]}
    assert "Account takeover" in chains and "Unauthorised administrative access" in chains
    takeover = chains["Account takeover"]
    assert [s["label"] for s in takeover["steps"]] == ["Find valid accounts", "Get a password", "Keep or reuse the session"]

    question = plan["verify_first"]["questions"][0]
    assert question["question"] == "Is 10.0.0.5 reachable from the internet?"
    assert "become LOW" in question["if_no"] and question["if_yes"] == "No priority changes."
