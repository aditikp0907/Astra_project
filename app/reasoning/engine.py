from app.domain.models.canonical_finding import (
    AssessmentContext,
    CanonicalFinding,
)


def calculate_priority(finding: CanonicalFinding) -> AssessmentContext:
    """
    ASTRA transparent rule-based prioritisation engine.

    CVSS remains technical severity.
    ASTRA score is a separate contextual prioritisation score.

    Unknown values contribute no score.
    Unknown values reduce confidence.
    """

    score = 0
    reasons: list[str] = []

    # -----------------------------
    # 1. Technical Severity
    # -----------------------------
    cvss = finding.vulnerability.cvss_score

    if cvss is not None:
        if cvss >= 9.0:
            score += 30
            reasons.append("Critical technical severity (CVSS >= 9.0)")
        elif cvss >= 7.0:
            score += 20
            reasons.append("High technical severity (CVSS >= 7.0)")
        elif cvss >= 4.0:
            score += 10
            reasons.append("Medium technical severity")
        else:
            score += 5
            reasons.append("Low technical severity")

    # -----------------------------
    # 2. Exploitation Likelihood
    # -----------------------------
    epss = finding.threat.epss_score

    if epss is not None:
        if epss >= 0.7:
            score += 25
            reasons.append("High exploitation likelihood (EPSS >= 0.70)")
        elif epss >= 0.3:
            score += 15
            reasons.append("Elevated exploitation likelihood")
        elif epss >= 0.1:
            score += 8
            reasons.append("Some exploitation likelihood detected")

    # -----------------------------
    # 3. Known Exploited Vulnerability
    # -----------------------------
    if finding.threat.kev_listed is True:
        score += 25
        reasons.append(
            "CVE is listed in the Known Exploited Vulnerabilities catalog"
        )

    # -----------------------------
    # 4. Threat Intelligence
    # -----------------------------
    if finding.threat.cti_available is True:
        score += 10
        reasons.append("Relevant cyber threat intelligence is available")

    # -----------------------------
    # 5. Internet Exposure
    # -----------------------------
    if finding.asset.internet_facing is True:
        score += 15
        reasons.append("Asset is internet-facing")

    # -----------------------------
    # 6. Asset Criticality
    # -----------------------------
    criticality_points = {
        "low": 5,
        "medium": 10,
        "high": 20,
    }

    criticality = finding.asset.criticality

    if criticality is not None:
        score += criticality_points.get(criticality, 0)

        if criticality == "high":
            reasons.append("Asset has high business/security criticality")
        elif criticality == "medium":
            reasons.append("Asset has medium criticality")

    # -----------------------------
    # 7. Data Sensitivity
    # -----------------------------
    sensitivity_points = {
        "low": 3,
        "medium": 7,
        "high": 15,
    }

    sensitivity = finding.asset.data_sensitivity

    if sensitivity is not None:
        score += sensitivity_points.get(sensitivity, 0)

        if sensitivity == "high":
            reasons.append("Asset contains highly sensitive data")

    # -----------------------------
    # 8. CIA Impact
    # -----------------------------
    impacts = {
        "low": 2,
        "medium": 5,
        "high": 10,
    }

    impact_fields = [
        (
            finding.impact.confidentiality,
            "Compromise could expose sensitive information",
        ),
        (
            finding.impact.integrity,
            "Compromise could allow important records to be modified",
        ),
        (
            finding.impact.availability,
            "Compromise could significantly disrupt the service",
        ),
    ]

    for impact, reason in impact_fields:
        if impact is not None:
            score += impacts.get(impact, 0)

            if impact == "high":
                reasons.append(reason)

    # -----------------------------
    # ASTRA Score Normalization
    # -----------------------------
    # Rule contributions may sum above 100.
    # ASTRA exposes a bounded 0-100 contextual score.
    score = min(score, 100)

    # -----------------------------
    # ASTRA Priority
    # -----------------------------
    if score >= 80:
        priority = "HIGH"
    elif score >= 50:
        priority = "MEDIUM"
    else:
        priority = "LOW"

    # -----------------------------
    # Confidence
    # -----------------------------
    signal_values = [
        finding.vulnerability.cvss_score,
        finding.threat.epss_score,
        finding.vulnerability.cve_id,
        finding.vulnerability.cwe_id,
        finding.threat.cti_available,
        finding.asset.asset_name,
        finding.asset.criticality,
    ]

    available_signals = sum(
        value is not None
        for value in signal_values
    )

    total_signals = len(signal_values)

    confidence = round(
        (available_signals / total_signals) * 100
    )

    return AssessmentContext(
        priority=priority,
        astra_score=score,
        confidence=confidence,
        reasons=reasons,
    )

