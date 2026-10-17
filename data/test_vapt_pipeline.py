import asyncio

from app.intelligence.enrichment.service import enrich_canonical_finding
from app.intelligence.ingestion.canonical_mapper import map_vapt_to_canonical
from app.intelligence.ingestion.json_parser import load_json_report
from app.intelligence.ingestion.normalizer import normalize_fields
from app.intelligence.ingestion.validator import validate_finding
from app.reasoning.engine import calculate_priority


async def main():
    findings = load_json_report("data/test_vapt.json")
    vapt_finding = normalize_fields(findings[0].raw_fields)
    validation = validate_finding(vapt_finding)

    finding = map_vapt_to_canonical(vapt_finding, finding_id="TEST-VAPT-1")
    finding, errors = await enrich_canonical_finding(finding)

    print("VALID:", validation["valid"])
    print("KEV:", finding.threat.kev_listed)
    print("ENRICHMENT ERRORS:", [error.message for error in errors])

    assessment = calculate_priority(finding)

    print("ASTRA ASSESSMENT:", assessment.model_dump(mode="json"))

    assert validation["valid"] is True
    assert assessment.priority is not None

    print("\nVAPT PIPELINE TEST PASSED")


asyncio.run(main())
