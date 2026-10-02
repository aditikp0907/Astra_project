from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from app.core.data_loader import load_findings
from app.reasoning.engine import calculate_priority
from app.enrichment.cve_service import get_cve
from app.enrichment.epss_service import get_epss
from app.enrichment.kev_service import get_kev
from app.models.vulnerability import Vulnerability

app = FastAPI(
    title="ASTRA",
    description="Adaptive Security Threat Reasoning and Assessment",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def root():
    return {
        "name": "ASTRA",
        "status": "online",
        "version": "0.1.0",
    }


@app.get("/api/findings")
def get_findings():
    try:
        findings = load_findings("data/sample_findings.json")

        results = []

        for finding in findings:
            analysis = calculate_priority(finding)

            results.append({
                "cve_id": finding.cve_id,
                "cwe_id": finding.cwe_id,
                "cvss_score": finding.cvss_score,
                "epss_score": finding.epss_score,
                "kev_listed": finding.kev_listed,
                "cti_available": finding.cti_available,
                "asset_name": finding.asset_name,
                "asset_ip": finding.asset_ip,
                "internet_facing": finding.internet_facing,
                "asset_criticality": finding.asset_criticality,
                "data_sensitivity": finding.data_sensitivity,
                "priority": analysis["priority"],
                "astra_score": analysis["score"],
                "confidence": analysis["confidence"],
                "reasons": analysis["reasons"],
            })

        return {
            "count": len(results),
            "findings": results,
        }

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Unable to process findings: {error}",
        ) from error


@app.get("/api/enrichment/cve/{cve_id}")
async def get_cve_enrichment(cve_id: str):
    try:
        return await get_cve(cve_id)

    except ValueError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        ) from error

    except Exception as error:
        raise HTTPException(
            status_code=502,
            detail=f"Unable to retrieve CVE intelligence: {error}",
        ) from error


@app.get("/api/enrichment/epss/{cve_id}")
async def get_epss_enrichment(cve_id: str):
    try:
        return await get_epss(cve_id)

    except ValueError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        ) from error

    except Exception as error:
        raise HTTPException(
            status_code=502,
            detail=f"Unable to retrieve EPSS intelligence: {error}",
        ) from error


class AssessmentRequest(Vulnerability):
    pass


@app.post("/api/assess")
async def assess_finding(finding: AssessmentRequest):
    try:
        cve_data = {}
        epss_data = {}
        kev_data = {}

        if finding.cve_id:
            cve_data = await get_cve(finding.cve_id)
            epss_data = await get_epss(finding.cve_id)
            kev_data = await get_kev(finding.cve_id)

        if cve_data:
            if not finding.cwe_id:
                finding.cwe_id = cve_data.get("cwe_id")

            if finding.cvss_score is None:
                finding.cvss_score = cve_data.get("cvss_score")

            if not finding.cvss_vector:
                finding.cvss_vector = cve_data.get("cvss_vector")

        if epss_data:
            finding.epss_score = epss_data.get("epss_score")

        if kev_data:
            finding.kev_listed = kev_data.get("kev_listed", False)

        analysis = calculate_priority(finding)

        return {
            "finding": {
                "cve_id": finding.cve_id,
                "cwe_id": finding.cwe_id,
                "cvss_score": finding.cvss_score,
                "cvss_vector": finding.cvss_vector,
                "epss_score": finding.epss_score,
                "kev_listed": finding.kev_listed,
                "cti_available": finding.cti_available,
                "asset_name": finding.asset_name,
                "asset_ip": finding.asset_ip,
                "internet_facing": finding.internet_facing,
                "asset_criticality": finding.asset_criticality,
                "data_sensitivity": finding.data_sensitivity,
                "confidentiality_impact": finding.confidentiality_impact,
                "integrity_impact": finding.integrity_impact,
                "availability_impact": finding.availability_impact,
            },
            "assessment": {
                "priority": analysis["priority"],
                "astra_score": analysis["score"],
                "confidence": analysis["confidence"],
                "reasons": analysis["reasons"],
            },
            "enrichment": {
                "cve": cve_data,
                "epss": epss_data,
                "kev": kev_data,
            },
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        ) from error

    except Exception as error:
        raise HTTPException(
            status_code=502,
            detail=f"Unable to assess finding: {error}",
        ) from error

