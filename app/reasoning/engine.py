"""
ASTRA Scoring Model 2.2 - deterministic, rule-based prioritisation.

The model combines four factors, each normalised to 0..1:

    Factor                    Weight  Evidence
    Technical severity        0.30    CVSS base score
    Exploitation likelihood   0.35    CISA KEV, exploitation in the wild, EPSS
    Exposure                  0.15    Internet-facing flag
    Business impact           0.20    Asset criticality, data sensitivity, CIA

    ASTRA score = 100 * sum(weight * factor)

Design rules (documented in docs/SCORING_MODEL.md):

- Exploitation evidence is a hierarchy, not a sum: KEV listing or observed
  exploitation means likelihood 1.0; otherwise the stronger of EPSS and
  exploitation demonstrated by the assessor decides. Evidence of the same
  thing is never counted twice.
- Findings without a CVSS score (most web-application findings) use the
  severity the VAPT report assigned, at reduced confidence, instead of
  the neutral default.
- Business impact takes the highest of criticality, sensitivity and CIA
  impact, because they describe overlapping consequences.
- Unknown is not "safe". A missing value uses a documented neutral default,
  is named in the reasons, and lowers confidence.
- Recording metadata (ATT&CK mappings, CTI availability) is not risk
  evidence and does not change the score.
- Policy guardrail: a KEV-listed vulnerability is at least HIGH, in line
  with CISA BOD 22-01, which requires remediation of all KEV entries.
- Missing evidence never lowers a tester's rating (model 2.2): when the
  report's severity is the only evidence, a Critical or High finding stays
  at least HIGH and a Medium one at least MEDIUM. ASTRA moves a finding
  below the tester's rating only on evidence (EPSS, exposure, impact).
- CVSS is an input only and is never modified.

Confidence is the share of the model's weight that rests on observed
evidence rather than defaults.
"""

from app.domain.models.canonical_finding import (
    AssessmentContext,
    AssessmentFactor,
    CanonicalFinding,
)
from app.domain.models.enums import AstraPriority


MODEL_VERSION = "2.2"

WEIGHTS = {
    "technical_severity": 0.30,
    "exploitation_likelihood": 0.35,
    "exposure": 0.15,
    "business_impact": 0.20,
}

# Defaults used when evidence is missing. Neither best nor worst case.
DEFAULT_SEVERITY = 0.5          # midpoint of the CVSS range
DEFAULT_LIKELIHOOD = 0.3        # most vulnerabilities are never exploited
DEFAULT_EXPOSURE = 0.75         # reachable unless shown to be internal
DEFAULT_IMPACT = 0.6            # between medium and high

# EPSS probability bands -> likelihood factor.
EPSS_BANDS = [
    (0.70, 0.90, "Very high exploitation likelihood (EPSS >= 0.70)"),
    (0.30, 0.75, "High exploitation likelihood (EPSS 0.30-0.69)"),
    (0.10, 0.60, "Elevated exploitation likelihood (EPSS 0.10-0.29)"),
    (0.01, 0.40, "Non-trivial exploitation likelihood (EPSS 0.01-0.09)"),
    (0.00, 0.20, "Low exploitation likelihood (EPSS < 0.01)"),
]

INTERNAL_EXPOSURE = 0.5         # internal assets remain reachable laterally

# The assessor exploited the issue on this asset (a working proof of
# concept). Strong, environment-specific evidence that the issue is
# exploitable, but not that attackers are exploiting it: equal to the
# "high" EPSS band and below KEV, and it does not trigger the KEV floor.
DEMONSTRATED_LIKELIHOOD = 0.75

# Report severity -> severity factor, used only without a CVSS score.
# Each value sits inside the CVSS v3 range the rating stands for.
REPORTED_SEVERITY = {
    "CRITICAL": (0.95, "Critical"),
    "HIGH": (0.8, "High"),
    "MEDIUM": (0.55, "Medium"),
    "LOW": (0.25, "Low"),
    "INFO": (0.0, "Informational"),
}

LEVELS = {
    "none": 0.1,
    "low": 0.3,
    "medium": 0.6,
    "moderate": 0.6,
    "high": 0.9,
    "critical": 1.0,
}

# Tier thresholds. MEDIUM is anchored so that, without asset context, a
# critical vulnerability (CVSS ~9) with no exploitation evidence is MEDIUM
# while a high-severity one with EPSS < 0.01 can be LOW. Checked on the
# T0 = 2023-04-01 calibration set (research/calibrate_thresholds.py) and
# evaluated out-of-sample on T0 = 2024-01-01 (research/evaluate.py).
HIGH_THRESHOLD = 70
MEDIUM_THRESHOLD = 57
KEV_FLOOR = HIGH_THRESHOLD
# Model 2.2: the score floor a tester's rating sets while nothing else is known.
REPORTED_FLOOR = {"CRITICAL": HIGH_THRESHOLD, "HIGH": HIGH_THRESHOLD, "MEDIUM": MEDIUM_THRESHOLD}

LOW_CONFIDENCE = 50


def calculate_priority(finding: CanonicalFinding) -> AssessmentContext:
    reasons: list[str] = []
    factors: list[AssessmentFactor] = []

    severity, severity_source, severity_detail = _technical_severity(
        finding, reasons
    )
    likelihood, likelihood_source, likelihood_detail, actively_exploited = (
        _exploitation_likelihood(finding, reasons)
    )
    exposure, exposure_source, exposure_detail = _exposure(finding, reasons)
    impact, impact_source, impact_detail = _business_impact(finding, reasons)

    for name, value, source, detail in (
        ("technical_severity", severity, severity_source, severity_detail),
        ("exploitation_likelihood", likelihood, likelihood_source, likelihood_detail),
        ("exposure", exposure, exposure_source, exposure_detail),
        ("business_impact", impact, impact_source, impact_detail),
    ):
        weight = WEIGHTS[name]
        factors.append(
            AssessmentFactor(
                name=name,
                value=round(value, 3),
                weight=weight,
                contribution=round(100 * weight * value, 1),
                source=source,
                detail=detail,
            )
        )

    score = round(sum(factor.contribution for factor in factors))
    score = min(max(score, 0), 100)

    if actively_exploited and score < KEV_FLOOR:
        score = KEV_FLOOR
        reasons.append(
            "Policy: actively exploited vulnerabilities are at least HIGH "
            "priority (CISA BOD 22-01; CERT-In)"
        )

    # The tester rated it; ASTRA has nothing to say otherwise. Absence of
    # evidence (unknown exploitation, exposure and impact) is not evidence
    # of lower risk, so it does not overrule the human assessment.
    reported = str(finding.vulnerability.reported_severity or "").strip().upper()
    # Only evidence of lower risk (an internal asset, low criticality, a low
    # EPSS) may take a finding below the testers' rating; evidence of higher
    # risk never does.
    defaults = {
        "exploitation_likelihood": DEFAULT_LIKELIHOOD,
        "exposure": DEFAULT_EXPOSURE,
        "business_impact": DEFAULT_IMPACT,
    }
    lower_risk_evidence = any(
        factor.source != "default" and factor.value < defaults[factor.name]
        for factor in factors
        if factor.name in defaults
    )
    floor = REPORTED_FLOOR.get(reported)
    if severity_source == "reported" and floor and not lower_risk_evidence and score < floor:
        score = floor
        reasons.append(
            f"Kept at the testers' rating ({reported.title()}): no evidence of lower "
            "exploitation, exposure or business impact to justify a lower priority"
        )

    if score >= HIGH_THRESHOLD:
        priority = AstraPriority.HIGH
    elif score >= MEDIUM_THRESHOLD:
        priority = AstraPriority.MEDIUM
    else:
        priority = AstraPriority.LOW

    version_match = (finding.raw_fields or {}).get("version_match") or {}
    if (finding.raw_fields or {}).get("cve_source") == "version_match":
        reasons.append(
            f"CVE matched from the reported version ({version_match.get('product')} "
            f"{version_match.get('version')}) in NVD; confirm the installed patch level"
        )
    elif version_match.get("scored") is False and version_match.get("cve_count"):
        kev_count = version_match.get("kev_count") or 0
        reasons.append(
            f"Also observed: {version_match.get('product')} {version_match.get('version')} "
            f"has {version_match['cve_count']} known CVEs"
            + (f", {kev_count} listed in CISA KEV" if kev_count else "")
            + "; not part of this finding's score (consider a separate finding)"
        )

    confidence = _confidence(factors, finding)

    if confidence < LOW_CONFIDENCE:
        reasons.append(
            f"Limited evidence ({confidence}% confidence): the priority relies "
            "on default values and needs analyst review"
        )

    return AssessmentContext(
        priority=priority,
        astra_score=score,
        confidence=confidence,
        reasons=reasons,
        factors=factors,
        model_version=MODEL_VERSION,
    )


# ============================================================
# Factors
# ============================================================

def _technical_severity(finding, reasons):
    cvss = _valid_number(
        finding.vulnerability.cvss_score, 0.0, 10.0, "CVSS score", reasons
    )

    if cvss is None:
        reported = str(finding.vulnerability.reported_severity or "").strip().upper()
        if reported == "INFORMATIONAL":
            reported = "INFO"
        if reported in REPORTED_SEVERITY:
            value, label = REPORTED_SEVERITY[reported]
            reasons.append(
                f"{label} severity as rated in the VAPT report (no CVSS score)"
            )
            return value, "reported", f"Report rating: {label}"

        reasons.append("Technical severity unknown (no CVSS score)")
        return DEFAULT_SEVERITY, "default", "No CVSS score; midpoint default used"

    if cvss >= 9.0:
        reasons.append("Critical technical severity (CVSS >= 9.0)")
    elif cvss >= 7.0:
        reasons.append("High technical severity (CVSS 7.0-8.9)")
    elif cvss >= 4.0:
        reasons.append("Medium technical severity (CVSS 4.0-6.9)")
    else:
        reasons.append("Low technical severity (CVSS < 4.0)")

    return cvss / 10.0, "observed", f"CVSS {cvss:g}"


def _exploitation_likelihood(finding, reasons):
    threat = finding.threat

    if threat.kev_listed is True:
        reasons.append("CVE is listed in CISA Known Exploited Vulnerabilities")
        return 1.0, "observed", "Listed in CISA KEV", True

    if threat.exploited_in_wild is True:
        certin = (finding.raw_fields or {}).get("certin") or {}
        if certin.get("exploited"):
            reasons.append(f"CERT-In ({certin.get('code')}) reports active exploitation in the wild")
            return 1.0, "observed", f"CERT-In {certin.get('code')}: actively exploited", True
        reasons.append("Evidence indicates exploitation in the wild")
        return 1.0, "observed", "Exploitation observed in the wild", True

    epss = _valid_number(threat.epss_score, 0.0, 1.0, "EPSS score", reasons)
    demonstrated = threat.exploit_demonstrated is True

    if epss is not None:
        for minimum, value, reason in EPSS_BANDS:
            if epss >= minimum:
                break
        if demonstrated and DEMONSTRATED_LIKELIHOOD > value:
            reasons.append(
                "Exploitation was demonstrated on this asset during the assessment"
            )
            return (
                DEMONSTRATED_LIKELIHOOD,
                "observed",
                f"Exploited by the assessor (EPSS {epss:.4f})",
                False,
            )
        reasons.append(reason)
        return value, "observed", f"EPSS {epss:.4f}", False

    if demonstrated:
        reasons.append(
            "Exploitation was demonstrated on this asset during the assessment"
        )
        return (
            DEMONSTRATED_LIKELIHOOD,
            "observed",
            "Exploited by the assessor during the test",
            False,
        )

    reasons.append("Exploitation likelihood unknown (no EPSS or KEV evidence)")
    return (
        DEFAULT_LIKELIHOOD,
        "default",
        "No EPSS or KEV evidence; base-rate default used",
        False,
    )


def _exposure(finding, reasons):
    internet_facing = finding.asset.internet_facing

    if internet_facing is True:
        reasons.append("Asset is internet-facing")
        return 1.0, "observed", "Internet-facing"

    if internet_facing is False:
        reasons.append("Asset is internal (not internet-facing)")
        return INTERNAL_EXPOSURE, "observed", "Internal asset"

    reasons.append("Exposure unknown (internet-facing status not provided)")
    return DEFAULT_EXPOSURE, "default", "Exposure not provided; default used"


def _business_impact(finding, reasons):
    candidates = [
        ("asset criticality", finding.asset.criticality),
        ("data sensitivity", finding.asset.data_sensitivity),
        ("confidentiality impact", finding.impact.confidentiality),
        ("integrity impact", finding.impact.integrity),
        ("availability impact", finding.impact.availability),
    ]

    observed = []

    for label, raw in candidates:
        level = _level(raw, label, reasons)
        if level is not None:
            observed.append((label, raw.strip().lower(), level))

    if not observed:
        reasons.append(
            "Business impact unknown (no criticality, sensitivity or CIA impact)"
        )
        return DEFAULT_IMPACT, "default", "No business context; default used"

    label, text, value = max(observed, key=lambda item: item[2])

    for item_label, item_text, item_value in observed:
        if item_value >= LEVELS["high"]:
            reasons.append(_impact_reason(item_label, item_text))

    return value, "observed", f"Highest: {label} {text}"


def _impact_reason(label, text):
    return {
        "asset criticality": f"Asset has {text} business/security criticality",
        "data sensitivity": f"Asset holds {text}-sensitivity data",
        "confidentiality impact": "Compromise could expose sensitive information",
        "integrity impact": "Compromise could allow important records to be modified",
        "availability impact": "Compromise could significantly disrupt the service",
    }[label]


# ============================================================
# Confidence
# ============================================================

def _confidence(factors, finding) -> int:
    observed_weight = sum(
        factor.weight for factor in factors if factor.source == "observed"
    )

    # A CVE matched from the product version, not named by the report:
    # its severity and exploitation evidence count as half-observed until
    # the analyst confirms the patch level.
    if (finding.raw_fields or {}).get("cve_source") == "version_match":
        observed_weight -= sum(
            factor.weight / 2
            for factor in factors
            if factor.source == "observed"
            and factor.name in ("technical_severity", "exploitation_likelihood")
        )

    # A report's severity rating is evidence, but coarser than a CVSS
    # score and set by one assessor: it counts as half-observed.
    observed_weight += sum(
        factor.weight / 2 for factor in factors if factor.source == "reported"
    )

    # An EPSS score without a KEV check is partial exploitation evidence:
    # it was measured, but known exploitation was not ruled out.
    likelihood = next(
        f for f in factors if f.name == "exploitation_likelihood"
    )
    if (
        likelihood.source == "observed"
        and finding.threat.kev_listed is None
        and finding.threat.exploited_in_wild is not True
        and finding.threat.epss_score is not None
    ):
        observed_weight -= likelihood.weight / 2

    return round(100 * observed_weight / sum(WEIGHTS.values()))


# ============================================================
# Input validation
# ============================================================

def _valid_number(value, minimum, maximum, label, reasons):
    if value is None:
        return None

    try:
        number = float(value)
    except (TypeError, ValueError):
        reasons.append(f"Ignored invalid {label} '{value}'")
        return None

    if number != number or not minimum <= number <= maximum:
        reasons.append(
            f"Ignored invalid {label} {value} "
            f"(expected {minimum:g}-{maximum:g})"
        )
        return None

    return number


def _level(raw, label, reasons):
    if raw is None or not str(raw).strip():
        return None

    level = LEVELS.get(str(raw).strip().lower())

    if level is None:
        reasons.append(f"Ignored unrecognised {label} '{raw}'")

    return level
