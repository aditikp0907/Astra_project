import asyncio

from app.intelligence.enrichment.service import enrich_canonical_finding
from app.intelligence.ingestion.canonical_mapper import map_vapt_to_canonical
from app.intelligence.ingestion.json_parser import load_json_report
from app.intelligence.ingestion.normalizer import normalize_fields
from app.reasoning.engine import calculate_priority


async def main():
    findings = load_json_report("data/test_vapt.json")
    vapt_finding = normalize_fields(findings[0].raw_fields)

    vapt_finding.asset_name = "Production-Test-Server"

    finding = map_vapt_to_canonical(vapt_finding, finding_id="TEST-REASONING-1")
    finding, errors = await enrich_canonical_finding(finding)

    assessment = calculate_priority(finding)

    print("\n=== ASTRA ASSESSMENT ===")
    print("Priority  :", assessment.priority)
    print("Score     :", assessment.astra_score)
    print("Confidence:", assessment.confidence)
    print("\nReasons:")
    for reason in assessment.reasons:
        print(" -", reason)

    if errors:
        print("\nEnrichment errors (non-fatal):")
        for error in errors:
            print(" -", error.message)

    assert assessment.priority is not None
    assert assessment.astra_score is not None
    # Enrichment may replace the vendor CVSS with the official NVD score;
    # the reasoning engine itself must never change it.
    cvss_before = finding.vulnerability.cvss_score
    calculate_priority(finding)
    assert finding.vulnerability.cvss_score == cvss_before, "CVSS must not be modified"

    print("\nREASONING PIPELINE TEST PASSED")


asyncio.run(main())
