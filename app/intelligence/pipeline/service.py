from app.assets.inventory import apply_inventory
from app.diagnostics import step
from app.domain.errors.models import AstraError, AstraErrorCode
from app.domain.models.canonical_finding import CanonicalFinding
from app.intelligence.enrichment.service import enrich_canonical_finding
from app.persistence.repository import FindingRepository
from app.knowledge.attack_mapping import suggest as suggest_attack_techniques
from app.knowledge.weakness import classify
from app.reasoning.engine import LOW_CONFIDENCE, calculate_priority


async def assess_canonical_finding(
    finding: CanonicalFinding,
) -> tuple[CanonicalFinding, list[AstraError]]:
    """
    Run the complete ASTRA assessment pipeline.

    Pipeline:
        Canonical Finding
        -> External Intelligence Enrichment
        -> ASTRA Reasoning
        -> Persistence

    Source failures do not prevent reasoning or persistence.
    """

    errors: list[AstraError] = []

    # ---------------------------------
    # 1. External intelligence
    # ---------------------------------
    try:
        with step("Enrich from NVD, FIRST EPSS and CISA KEV"):
            finding, enrichment_errors = await enrich_canonical_finding(
                finding
            )
        errors.extend(enrichment_errors)

    except AstraError as error:
        errors.append(error)

    # ---------------------------------
    # 2. Organisational context
    # ---------------------------------
    # Context the analyst recorded for this asset applies to new findings.
    try:
        with step("Apply asset inventory"):
            apply_inventory(finding)
    except Exception as error:
        errors.append(
            AstraError(
                code=AstraErrorCode.DATABASE_ERROR,
                message="Asset inventory unavailable; finding context used as given.",
                source="asset_inventory",
                details={"finding_id": finding.finding_id, "error": str(error)},
            )
        )

    # ---------------------------------
    # 3. Weakness type and ATT&CK techniques
    # ---------------------------------
    # The report and NVD give no CWE: read it from the finding's own words.
    add_inferred_weakness(finding)

    # ---------------------------------
    # 4. ASTRA reasoning
    # ---------------------------------
    try:
        with step("Score"):
            finding.assessment = calculate_priority(finding)

        # A priority resting mostly on default values needs a human.
        if (finding.assessment.confidence or 0) < LOW_CONFIDENCE:
            finding.requires_review = True

    except Exception as error:
        reasoning_error = AstraError(
            code=AstraErrorCode.INTERNAL_ERROR,
            message="ASTRA reasoning failed.",
            source="reasoning",
            details={
                "finding_id": finding.finding_id,
                "error": str(error),
            },
        )

        errors.append(reasoning_error)

    # Suggested techniques for the analyst; they never change the score.
    try:
        with step("Map MITRE ATT&CK"):
            finding.raw_fields["attack_mappings"] = suggest_attack_techniques(finding)
    except Exception as error:
        errors.append(
            AstraError(
                code=AstraErrorCode.INTERNAL_ERROR,
                message="ATT&CK suggestions unavailable for this finding.",
                source="attack_mapping",
                details={"finding_id": finding.finding_id, "error": str(error)},
            )
        )

    # ---------------------------------
    # 5. Persistence
    # ---------------------------------
    try:
        with step("Save"):
            repository = FindingRepository()
            repository.save(finding)

    except Exception as error:
        database_error = AstraError(
            code=AstraErrorCode.DATABASE_ERROR,
            message="Failed to persist ASTRA finding.",
            source="persistence",
            details={
                "finding_id": finding.finding_id,
                "error": str(error),
            },
        )

        errors.append(database_error)

    return finding, errors


def add_inferred_weakness(finding: CanonicalFinding) -> None:
    """Set the CWE from the finding's title or description when none is known."""
    if finding.vulnerability.cwe_id:
        return
    weakness = classify(finding.title, finding.description)
    if weakness:
        finding.vulnerability.cwe_id = weakness["cwe_id"]
        finding.raw_fields["cwe_source"] = f"inferred from the finding {weakness['matched_in']}"
        finding.raw_fields["weakness_name"] = weakness["name"]
