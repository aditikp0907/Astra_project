"""
SSVC decisions for VAPT findings, with their assumptions made visible.

Stakeholder-Specific Vulnerability Categorization (Spring et al., SEI 2019;
CISA SSVC Guide, 2022) replaces a severity number with one of four
decisions, Track, Track*, Attend or Act, reached through four decision
points. CISA's guide asks analysts never to answer "unknown" but to assume
the most reasonable value. In practice the assumptions then disappear from
the decision.

ASTRA fills the four decision points automatically from a finding's
evidence, records for each one whether it was observed or assumed and why,
and re-runs the decision with every assumed input set to its other values.
If the decision changes, the unknown fact is decision-relevant and becomes
a question for the analyst. The decision table is CISA's (Table 9, SSVC
Guide), unchanged.
"""

from __future__ import annotations

from itertools import product
from typing import Any

from app.domain.models.canonical_finding import CanonicalFinding

# CISA SSVC Guide, Table 9: (exploitation, automatable, technical impact,
# mission & well-being) -> decision.
_TABLE = {
    ("none", "no", "partial", "low"): "Track", ("none", "no", "partial", "medium"): "Track",
    ("none", "no", "partial", "high"): "Track", ("none", "no", "total", "low"): "Track",
    ("none", "no", "total", "medium"): "Track", ("none", "no", "total", "high"): "Track*",
    ("none", "yes", "partial", "low"): "Track", ("none", "yes", "partial", "medium"): "Track",
    ("none", "yes", "partial", "high"): "Attend", ("none", "yes", "total", "low"): "Track",
    ("none", "yes", "total", "medium"): "Track", ("none", "yes", "total", "high"): "Attend",
    ("poc", "no", "partial", "low"): "Track", ("poc", "no", "partial", "medium"): "Track",
    ("poc", "no", "partial", "high"): "Track*", ("poc", "no", "total", "low"): "Track",
    ("poc", "no", "total", "medium"): "Track*", ("poc", "no", "total", "high"): "Attend",
    ("poc", "yes", "partial", "low"): "Track", ("poc", "yes", "partial", "medium"): "Track",
    ("poc", "yes", "partial", "high"): "Attend", ("poc", "yes", "total", "low"): "Track",
    ("poc", "yes", "total", "medium"): "Track*", ("poc", "yes", "total", "high"): "Attend",
    ("active", "no", "partial", "low"): "Track", ("active", "no", "partial", "medium"): "Track",
    ("active", "no", "partial", "high"): "Attend", ("active", "no", "total", "low"): "Track",
    ("active", "no", "total", "medium"): "Attend", ("active", "no", "total", "high"): "Act",
    ("active", "yes", "partial", "low"): "Attend", ("active", "yes", "partial", "medium"): "Attend",
    ("active", "yes", "partial", "high"): "Act", ("active", "yes", "total", "low"): "Attend",
    ("active", "yes", "total", "medium"): "Act", ("active", "yes", "total", "high"): "Act",
}
VALUES = {
    "exploitation": ("none", "poc", "active"),
    "automatable": ("no", "yes"),
    "technical_impact": ("partial", "total"),
    "mission_wellbeing": ("low", "medium", "high"),
}
RANK = {"Track": 0, "Track*": 1, "Attend": 2, "Act": 3}
MEANING = {
    "Act": "Act now: leadership involved, fix as soon as possible.",
    "Attend": "Attend: supervisors involved, fix sooner than the normal update cycle.",
    "Track*": "Track closely: fix in the normal update cycle, watch for changes.",
    "Track": "Track: fix in the normal update cycle.",
}
LABELS = {
    "exploitation": "Exploitation",
    "automatable": "Automatable",
    "technical_impact": "Technical impact",
    "mission_wellbeing": "Mission & well-being",
}

# Weaknesses with a well-known method of exploitation (CISA's second
# definition of "Public PoC": e.g. a web proxy for TLS or injection flaws).
_WELL_KNOWN = {
    "CWE-89", "CWE-79", "CWE-78", "CWE-77", "CWE-94", "CWE-22", "CWE-352", "CWE-287", "CWE-306",
    "CWE-862", "CWE-285", "CWE-639", "CWE-798", "CWE-1392", "CWE-319", "CWE-295", "CWE-326",
    "CWE-327", "CWE-294", "CWE-384", "CWE-613", "CWE-307", "CWE-521", "CWE-204", "CWE-601",
    "CWE-611", "CWE-918", "CWE-502", "CWE-434",
}
# An attacker can run these at scale without a victim's help or a privileged
# network position.
_AUTOMATABLE = {
    "CWE-89", "CWE-78", "CWE-77", "CWE-94", "CWE-22", "CWE-287", "CWE-306", "CWE-862", "CWE-285",
    "CWE-798", "CWE-1392", "CWE-307", "CWE-521", "CWE-204", "CWE-918", "CWE-502", "CWE-434",
    "CWE-611", "CWE-1104", "CWE-200", "CWE-749", "CWE-1188",
}
# Need a victim's action (a click) or a position on the network path.
_NOT_AUTOMATABLE = {
    "CWE-79", "CWE-352", "CWE-1021", "CWE-601", "CWE-319", "CWE-295", "CWE-326", "CWE-327",
    "CWE-294", "CWE-384", "CWE-613", "CWE-1018", "CWE-1004", "CWE-614", "CWE-693",
}
# Exploitation gives total control or total disclosure.
_TOTAL = {"CWE-89", "CWE-78", "CWE-77", "CWE-94", "CWE-287", "CWE-306", "CWE-798", "CWE-1392", "CWE-502", "CWE-434"}


def decide(finding: CanonicalFinding) -> dict[str, Any]:
    """The SSVC decision for a finding, its inputs and the assumptions in it."""
    inputs = {
        "exploitation": _exploitation(finding),
        "automatable": _automatable(finding),
        "technical_impact": _technical_impact(finding),
        "mission_wellbeing": _mission(finding),
    }
    decision = _lookup({key: item["value"] for key, item in inputs.items()})

    # Every combination of the assumed inputs' possible values.
    assumed = [key for key, item in inputs.items() if item["assumed"]]
    outcomes: dict[str, list[dict]] = {}
    for combo in product(*(VALUES[key] for key in assumed)):
        values = {key: item["value"] for key, item in inputs.items()}
        values.update(dict(zip(assumed, combo)))
        outcome = _lookup(values)
        if outcome != decision:
            outcomes.setdefault(outcome, []).append(dict(zip(assumed, combo)))
    flips = []
    for key in assumed:
        for value in VALUES[key]:
            if value == inputs[key]["value"]:
                continue
            values = {k: item["value"] for k, item in inputs.items()}
            values[key] = value
            outcome = _lookup(values)
            if outcome != decision:
                flips.append({
                    "input": key,
                    "label": LABELS[key],
                    "if_value": value,
                    "decision": outcome,
                    "text": f"If {LABELS[key].lower()} is “{value}”, the decision becomes {outcome}.",
                })
    return {
        "decision": decision,
        "meaning": MEANING[decision],
        "inputs": [{"key": key, "label": LABELS[key], **item} for key, item in inputs.items()],
        "assumed": [LABELS[key] for key in assumed],
        "stable": not outcomes,
        "range": sorted({decision, *outcomes}, key=RANK.get),
        "flips": flips,
    }


def _lookup(values: dict[str, str]) -> str:
    return _TABLE[(values["exploitation"], values["automatable"], values["technical_impact"], values["mission_wellbeing"])]


def _item(value: str, why: str, assumed: bool) -> dict:
    return {"value": value, "why": why, "assumed": assumed}


def _exploitation(f: CanonicalFinding) -> dict:
    cwe = f.vulnerability.cwe_id or ""
    if f.threat.kev_listed:
        return _item("active", f"{f.vulnerability.cve_id} is on CISA's Known Exploited Vulnerabilities list", False)
    if f.threat.exploited_in_wild:
        certin = (f.raw_fields or {}).get("certin") or {}
        if certin.get("exploited"):
            return _item("active", f"CERT-In note {certin.get('code')} reports it is actively exploited", False)
        return _item("active", "Exploitation in the wild has been reported", False)
    if f.threat.exploit_demonstrated:
        return _item("poc", "The testers exploited it during the assessment", False)
    if cwe in _WELL_KNOWN:
        return _item("poc", f"{cwe} has a well-known, public method of exploitation", False)
    if f.vulnerability.cve_id and (f.threat.epss_score or 0) >= 0.1:
        return _item("poc", f"EPSS {round(f.threat.epss_score * 100)}% suggests a public exploit exists; not confirmed", True)
    return _item("none", "No exploitation evidence found; assumed none", True)


def _automatable(f: CanonicalFinding) -> dict:
    vector = (f.vulnerability.cvss_vector or "").upper()
    cwe = f.vulnerability.cwe_id or ""
    raw = f.raw_fields or {}
    if raw.get("authentication_required") is True:
        return _item("no", "The report says an attacker must first log in", False)
    if "AV:N" in vector and "AC:L" in vector and "PR:N" in vector and "UI:N" in vector:
        return _item("yes", "CVSS vector: network, low complexity, no privileges, no user action", False)
    if vector and ("UI:R" in vector or "AV:L" in vector or "AV:P" in vector or "AV:A" in vector):
        return _item("no", "CVSS vector: needs user action or local/adjacent access", False)
    if cwe in _AUTOMATABLE:
        return _item("yes", f"{cwe} can be exploited at scale without a victim's help", False)
    if cwe in _NOT_AUTOMATABLE:
        return _item("no", f"{cwe} needs a victim's action or a position on the network path", False)
    return _item("yes", "Not known; assumed automatable (the safer assumption)", True)


def _technical_impact(f: CanonicalFinding) -> dict:
    vector = (f.vulnerability.cvss_vector or "").upper()
    cwe = f.vulnerability.cwe_id or ""
    if "C:H" in vector and "I:H" in vector:
        return _item("total", "CVSS vector: high confidentiality and integrity impact", False)
    if vector and ("C:" in vector or "I:" in vector):
        return _item("partial", "CVSS vector: limited confidentiality or integrity impact", False)
    if cwe in _TOTAL:
        return _item("total", f"{cwe} typically gives full control or full data access", False)
    if cwe:
        return _item("partial", f"{cwe} typically gives limited control or information", False)
    return _item("total", "Not known; assumed total (the safer assumption)", True)


def _mission(f: CanonicalFinding) -> dict:
    level = {"CRITICAL": "high", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
    criticality = str(f.asset.criticality or "").upper()
    sensitivity = str(f.asset.data_sensitivity or "").upper()
    if criticality in level or sensitivity in level:
        values = [level[v] for v in (criticality, sensitivity) if v in level]
        value = max(values, key=VALUES["mission_wellbeing"].index)
        return _item(value, "From the asset inventory (criticality and data sensitivity)", False)
    return _item("medium", "Asset criticality not recorded; assumed medium", True)
