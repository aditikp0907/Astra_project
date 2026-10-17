from app.assets.inventory import apply_inventory
from app.domain.errors.models import AstraError, AstraErrorCode
from app.domain.models.canonical_finding import CanonicalFinding
from app.intelligence.enrichment.service import enrich_canonical_finding
from app.persistence.repository import FindingRepository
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
    # 3. ASTRA reasoning
    # ---------------------------------
    try:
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

    # ---------------------------------
    # 4. Persistence
    # ---------------------------------
    try:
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
