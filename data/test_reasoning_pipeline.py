import asyncio

from app.intelligence.ingestion.json_parser import load_json_report
from app.intelligence.ingestion.normalizer import normalize_fields
from app.intelligence.ingestion.mapper import build_vulnerability
from app.enrichment.cve_service import get_cve
from app.enrichment.epss_service import get_epss
from app.enrichment.kev_service import get_kev
from app.reasoning.engine import calculate_priority

async def main():
    findings = load_json_report("data/test_vapt.json")
    finding = normalize_fields(findings[0].raw_fields)

    finding.asset_name = "Production-Test-Server"

    cve = await get_cve(finding.cve_id)
    epss = await get_epss(finding.cve_id)
    kev = await get_kev(finding.cve_id)

    vulnerability = build_vulnerability(
        finding=finding,
        cve_data=cve,
        epss_data=epss,
        kev_data=kev,
    )

    assessment = calculate_priority(vulnerability)

    print("\n=== ASTRA ASSESSMENT ===")
    print("Priority :", assessment["priority"])
    print("Score    :", assessment["score"])
    print("Confidence:", assessment["confidence"])
    print("\nReasons:")
    for reason in assessment["reasons"]:
        print(" -", reason)

asyncio.run(main())
