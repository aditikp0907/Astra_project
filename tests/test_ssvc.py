"""CISA SSVC decisions with visible assumptions, and the fix-order evaluation."""

from app.domain.models.canonical_finding import (
    AssessmentContext,
    AssetContext,
    CanonicalFinding,
    ThreatContext,
    VulnerabilityContext,
)
from app.reasoning.engine import calculate_priority
from app.remediation.playbook import finding_plan
from app.remediation.ssvc import _TABLE, decide
from app.remediation.strategy import decision_plan


def finding(cwe=None, cve=None, vector=None, kev=False, exploited=False, criticality=None, severity="HIGH", host="10.0.0.5"):
    f = CanonicalFinding(
        finding_id=f"S-{abs(hash((cwe, cve, vector, kev, exploited, criticality, host))) % 10**7}",
        title=f"Finding {cwe or cve}",
        vulnerability=VulnerabilityContext(cwe_id=cwe, cve_id=cve, cvss_vector=vector, reported_severity=severity),
        asset=AssetContext(asset_ip=host, criticality=criticality),
        threat=ThreatContext(kev_listed=kev, exploit_demonstrated=exploited),
        raw_fields={"asset_ips": [host]},
    )
    f.assessment = calculate_priority(f)
    return f


def test_table_is_cisas_36_rows():
    assert len(_TABLE) == 36
    # Spot checks against CISA SSVC Guide, Table 9.
    assert _TABLE[("active", "yes", "total", "high")] == "Act"
    assert _TABLE[("active", "no", "total", "medium")] == "Attend"
    assert _TABLE[("poc", "yes", "total", "medium")] == "Track*"
    assert _TABLE[("none", "no", "total", "high")] == "Track*"
    assert _TABLE[("none", "yes", "partial", "high")] == "Attend"
    assert _TABLE[("poc", "no", "partial", "low")] == "Track"


def test_kev_with_full_vector_is_act_and_shows_the_assumed_mission():
    result = decide(finding(cve="CVE-2021-44228", kev=True, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"))
    assert result["decision"] == "Act"
    inputs = {i["key"]: i for i in result["inputs"]}
    assert inputs["exploitation"]["value"] == "active" and not inputs["exploitation"]["assumed"]
    assert inputs["mission_wellbeing"]["assumed"] is True
    # If the asset turns out to matter little, the decision drops.
    assert any(flip["if_value"] == "low" and flip["decision"] == "Attend" for flip in result["flips"])
    assert result["stable"] is False


def test_known_context_makes_the_decision_stable():
    result = decide(finding(cwe="CWE-79", criticality="LOW"))
    assert result["decision"] == "Track"
    assert result["assumed"] == []
    assert result["stable"] is True


def test_exploited_in_the_test_counts_as_public_poc():
    inputs = {i["key"]: i for i in decide(finding(cwe="CWE-89", exploited=True))["inputs"]}
    assert inputs["exploitation"]["value"] == "poc"
    assert inputs["technical_impact"]["value"] == "total"


def test_plan_reports_ssvc_disagreements_and_evaluates_the_order():
    findings = [
        finding(cwe="CWE-79", severity="HIGH", host="10.0.0.5"),
        finding(cve="CVE-2021-44228", kev=True, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", severity="LOW", host="10.0.0.6"),
        finding(cwe="CWE-326", severity="MEDIUM", host="10.0.0.7"),
        finding(cwe="CWE-287", severity="CRITICAL", host="10.0.0.5"),
    ]
    plans = {f.finding_id: finding_plan(f) for f in findings}
    plan = decision_plan(findings, plans)
    counts = plan["ssvc"]["counts"]
    assert sum(counts.values()) == 4 and counts["Act"] == 1
    evaluation = plan["evaluation"]
    names = [order["name"] for order in evaluation["orders"]]
    assert names == ["ASTRA's order", "By the report's severity", "By CVSS score"]
    # The KEV finding the report rated Low is fixed first by ASTRA, not last.
    assert evaluation["orders"][0]["open_risk_percent"] <= evaluation["orders"][1]["open_risk_percent"]
