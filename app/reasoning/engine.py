from app.models.vulnerability import Vulnerability


def calculate_priority(finding: Vulnerability) -> dict:
    """
    ASTRA transparent rule-based prioritisation engine.

    CVSS is treated as technical severity.
    ASTRA priority is determined using threat and environmental context.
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
    if finding.kev_listed:
        score += 25
        reasons.append("CVE is listed in the Known Exploited Vulnerabilities catalog")

    # -----------------------------
    # 4. Threat Intelligence
    # -----------------------------
    if finding.cti_available:
        score += 10
        reasons.append("Relevant cyber threat intelligence is available")

    # -----------------------------
    # 5. Internet Exposure
    # -----------------------------
    if finding.internet_facing:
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

    impact_score = (
        impacts[finding.confidentiality_impact]
        + impacts[finding.integrity_impact]
        + impacts[finding.availability_impact]
    )

    score += impact_score

    if finding.confidentiality_impact == "high":
        reasons.append("Compromise could expose sensitive information")

    if finding.integrity_impact == "high":
        reasons.append("Compromise could allow important records to be modified")

    if finding.availability_impact == "high":
        reasons.append("Compromise could significantly disrupt the service")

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
    available_signals = 0
    total_signals = 7

    available_signals += finding.cvss_score is not None
    available_signals += finding.epss_score is not None
    available_signals += finding.cve_id is not None
    available_signals += finding.cwe_id is not None
    available_signals += finding.cti_available
    available_signals += finding.asset_name is not None
    available_signals += finding.asset_criticality is not None

    confidence = round((available_signals / total_signals) * 100)

    return {
        "priority": priority,
        "score": score,
        "confidence": confidence,
        "reasons": reasons,
    }
