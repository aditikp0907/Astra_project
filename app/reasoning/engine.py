from app.domain.models.canonical_finding import (
    AssessmentContext,
    CanonicalFinding,
)


def calculate_priority(
    finding: CanonicalFinding,
) -> AssessmentContext:
    """
    ASTRA deterministic, rule-based prioritisation engine.

    CVSS remains the original technical severity standard.
    ASTRA does not modify CVSS.

    Technical/threat risk = 60%
    Environmental/context risk = 40%

    Unknown values contribute zero points and reduce confidence.
    """

    technical_score = 0
    contextual_score = 0
    reasons: list[str] = []

    # ============================================================
    # 1. TECHNICAL SEVERITY — CVSS
    # ============================================================

    cvss = finding.vulnerability.cvss_score

    if cvss is not None:

        if cvss >= 9.0:
            technical_score += 30
            reasons.append(
                "Critical technical severity (CVSS >= 9.0)"
            )

        elif cvss >= 7.0:
            technical_score += 20
            reasons.append(
                "High technical severity (CVSS >= 7.0)"
            )

        elif cvss >= 4.0:
            technical_score += 10
            reasons.append(
                "Medium technical severity (CVSS 4.0-6.9)"
            )

        else:
            technical_score += 5
            reasons.append(
                "Low technical severity (CVSS < 4.0)"
            )

    # ============================================================
    # 2. EXPLOITATION LIKELIHOOD — EPSS
    # ============================================================

    epss = finding.threat.epss_score

    if epss is not None:

        if epss >= 0.70:
            technical_score += 25
            reasons.append(
                "Very high exploitation likelihood (EPSS >= 0.70)"
            )

        elif epss >= 0.30:
            technical_score += 18
            reasons.append(
                "High exploitation likelihood (EPSS 0.30-0.69)"
            )

        elif epss >= 0.10:
            technical_score += 10
            reasons.append(
                "Elevated exploitation likelihood (EPSS 0.10-0.29)"
            )

        elif epss >= 0.01:
            technical_score += 5
            reasons.append(
                "Non-trivial exploitation likelihood (EPSS 0.01-0.09)"
            )

        else:
            reasons.append(
                "Low exploitation likelihood (EPSS < 0.01)"
            )

    # ============================================================
    # 3. CISA KEV
    # ============================================================

    if finding.threat.kev_listed is True:
        technical_score += 25
        reasons.append(
            "CVE is listed in CISA Known Exploited Vulnerabilities"
        )

    # ============================================================
    # 4. ADDITIONAL THREAT INTELLIGENCE
    # ============================================================

    if finding.threat.cti_available is True:
        technical_score += 5
        reasons.append(
            "Relevant cyber threat intelligence is available"
        )

    if finding.threat.exploited_in_wild is True:
        technical_score += 15
        reasons.append(
            "Evidence indicates exploitation in the wild"
        )

    if finding.threat.threat_actor is not None:
        technical_score += 5
        reasons.append(
            "Threat actor association is available"
        )

    if finding.threat.campaign is not None:
        technical_score += 5
        reasons.append(
            "Campaign association is available"
        )

    if finding.threat.malware is not None:
        technical_score += 5
        reasons.append(
            "Malware association is available"
        )

    if finding.threat.attack_technique is not None:
        technical_score += 5
        reasons.append(
            "MITRE ATT&CK technique context is available"
        )

    # Maximum technical score = 120.

    # ============================================================
    # 5. INTERNET EXPOSURE
    # ============================================================

    if finding.asset.internet_facing is True:
        contextual_score += 15
        reasons.append(
            "Asset is internet-facing"
        )

    # ============================================================
    # 6. ASSET CRITICALITY
    # ============================================================

    criticality_points = {
        "low": 5,
        "medium": 10,
        "high": 20,
    }

    criticality = finding.asset.criticality

    if criticality is not None:

        points = criticality_points.get(
            criticality.lower(),
            0,
        )

        contextual_score += points

        if criticality.lower() == "high":
            reasons.append(
                "Asset has high business/security criticality"
            )

        elif criticality.lower() == "medium":
            reasons.append(
                "Asset has medium business/security criticality"
            )

        elif criticality.lower() == "low":
            reasons.append(
                "Asset has low business/security criticality"
            )

    # ============================================================
    # 7. DATA SENSITIVITY
    # ============================================================

    sensitivity_points = {
        "low": 3,
        "medium": 7,
        "high": 15,
    }

    sensitivity = finding.asset.data_sensitivity

    if sensitivity is not None:

        points = sensitivity_points.get(
            sensitivity.lower(),
            0,
        )

        contextual_score += points

        if sensitivity.lower() == "high":
            reasons.append(
                "Asset contains highly sensitive data"
            )

        elif sensitivity.lower() == "medium":
            reasons.append(
                "Asset contains moderately sensitive data"
            )

    # ============================================================
    # 8. CIA IMPACT
    # ============================================================

    impact_points = {
        "low": 2,
        "medium": 5,
        "high": 10,
    }

    cia_fields = [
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

    for impact, impact_reason in cia_fields:

        if impact is None:
            continue

        normalized = impact.lower()

        contextual_score += impact_points.get(
            normalized,
            0,
        )

        if normalized == "high":
            reasons.append(impact_reason)

    # Maximum contextual score = 80.

    # ============================================================
    # 9. NORMALISE TWO COMPONENTS
    # ============================================================

    technical_component = (
        min(max(technical_score, 0), 120) / 120
    ) * 60

    contextual_component = (
        min(max(contextual_score, 0), 80) / 80
    ) * 40

    score = round(
        technical_component + contextual_component
    )

    score = min(max(score, 0), 100)

    # ============================================================
    # 10. ASTRA PRIORITY
    # ============================================================

    if score >= 80:
        priority = "HIGH"

    elif score >= 50:
        priority = "MEDIUM"

    else:
        priority = "LOW"

    # ============================================================
    # 11. EVIDENCE-BASED CONFIDENCE
    # ============================================================

    evidence = 0

    total = 11

    if finding.vulnerability.cve_id is not None:
        evidence += 1

    if finding.vulnerability.cwe_id is not None:
        evidence += 1

    if finding.vulnerability.cvss_score is not None:
        evidence += 1

    if finding.threat.epss_score is not None:
        evidence += 1

    if finding.threat.kev_listed is not None:
        evidence += 1

    if finding.asset.internet_facing is not None:
        evidence += 1

    if finding.asset.criticality is not None:
        evidence += 1

    if finding.asset.data_sensitivity is not None:
        evidence += 1

    if finding.impact.confidentiality is not None:
        evidence += 1

    if finding.impact.integrity is not None:
        evidence += 1

    if finding.impact.availability is not None:
        evidence += 1

    confidence = round(
        (evidence / total) * 100
    )

    confidence = min(max(confidence, 0), 100)

    # ============================================================
    # 12. RETURN
    # ============================================================

    return AssessmentContext(
        priority=priority,
        astra_score=score,
        confidence=confidence,
        reasons=reasons,
    )

