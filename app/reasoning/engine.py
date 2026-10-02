from app.models.vulnerability import Vulnerability


def calculate_priority(finding: Vulnerability) -> dict:
    """
    ASTRA transparent rule-based prioritisation engine.

    CVSS is treated as technical severity.
    ASTRA priority is determined using threat and environmental context.

    Unknown values contribute no score.
    Unknown values also reduce confidence.
    """

    score = 0
    reasons = []

    # -----------------------------
    # 1. Technical Severity
    # -----------------------------
    if finding.cvss_score is not None:
        if finding.cvss_score >= 9.0:
            score += 30
            reasons.append("Critical technical severity (CVSS >= 9.0)")
        elif finding.cvss_score >= 7.0:
            score += 20
            reasons.append("High technical severity (CVSS >= 7.0)")
        elif finding.cvss_score >= 4.0:
            score += 10
            reasons.append("Medium technical severity")
        else:
            score += 5
            reasons.append("Low technical severity")

    # -----------------------------
    # 2. Exploitation Likelihood
    # -----------------------------
    if finding.epss_score is not None:
        if finding.epss_score >= 0.7:
            score += 25
            reasons.append("High exploitation likelihood (EPSS >= 0.70)")
        elif finding.epss_score >= 0.3:
            score += 15
            reasons.append("Elevated exploitation likelihood")
        elif finding.epss_score >= 0.1:
            score += 8
            reasons.append("Some exploitation likelihood detected")

    # -----------------------------
    # 3. Known Exploited Vulnerability
    # -----------------------------
    if finding.kev_listed is True:
        score += 25
        reasons.append(
            "CVE is listed in the Known Exploited Vulnerabilities catalog"
        )

    # -----------------------------
    # 4. Threat Intelligence
    # -----------------------------
    if finding.cti_available is True:
        score += 10
        reasons.append("Relevant cyber threat intelligence is available")

    # -----------------------------
    # 5. Internet Exposure
    # -----------------------------
    if finding.internet_facing is True:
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

    if finding.asset_criticality is not None:
        score += criticality_points[finding.asset_criticality]

        if finding.asset_criticality == "high":
            reasons.append("Asset has high business/security criticality")
        elif finding.asset_criticality == "medium":
            reasons.append("Asset has medium criticality")

    # -----------------------------
    # 7. Data Sensitivity
    # -----------------------------
    sensitivity_points = {
        "low": 3,
        "medium": 7,
        "high": 15,
    }

    if finding.data_sensitivity is not None:
        score += sensitivity_points[finding.data_sensitivity]

        if finding.data_sensitivity == "high":
            reasons.append("Asset contains highly sensitive data")

    # -----------------------------
    # 8. Impact
    # -----------------------------
    impacts = {
        "low": 2,
        "medium": 5,
        "high": 10,
    }

    impact_fields = [
        ("confidentiality_impact", "Compromise could expose sensitive information"),
        ("integrity_impact", "Compromise could allow important records to be modified"),
        ("availability_impact", "Compromise could significantly disrupt the service"),
    ]

    for field_name, reason in impact_fields:
        impact = getattr(finding, field_name)

        if impact is not None:
            score += impacts[impact]

            if impact == "high":
                reasons.append(reason)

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
        finding.cvss_score,
        finding.epss_score,
        finding.cve_id,
        finding.cwe_id,
        finding.cti_available,
        finding.asset_name,
        finding.asset_criticality,
    ]

    available_signals = sum(
        value is not None
        for value in signal_values
    )

    total_signals = len(signal_values)
    confidence = round(
        (available_signals / total_signals) * 100
    )

    return {
        "priority": priority,
        "score": score,
        "confidence": confidence,
        "reasons": reasons,
    }
