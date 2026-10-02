from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from app.domain.errors.models import AstraError
from app.domain.models.canonical_finding import CanonicalFinding
from app.enrichment.cve_service import get_cve
from app.enrichment.epss_service import get_epss
from app.enrichment.kev_service import get_kev
from app.intelligence.pipeline.service import assess_canonical_finding
from app.persistence.repository import FindingRepository
from app.domain.models.enums import AnalystDecision


app = FastAPI(
    title="ASTRA",
    description="Adaptive Security Threat Reasoning and Assessment",
    version="0.2.0",
)


# ==========================================
# CORS
# ==========================================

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


# ==========================================
# API REQUEST MODELS
# ==========================================

class AssessmentRequest(BaseModel):
    finding_id: str | None = None
    title: str | None = None
    description: str | None = None

    vulnerability: dict = Field(default_factory=dict)
    asset: dict = Field(default_factory=dict)
    threat: dict = Field(default_factory=dict)
    impact: dict = Field(default_factory=dict)

    source_name: str | None = None
    source_document: str | None = None
    raw_fields: dict = Field(default_factory=dict)

    extraction_confidence: float | None = None
    requires_review: bool = False


# ==========================================
# HELPERS
# ==========================================

def serialize_error(error: AstraError) -> dict:
    return error.model_dump()


def serialize_finding(finding: CanonicalFinding) -> dict:
    return finding.model_dump(mode="json")


# ==========================================
# ROOT
# ==========================================


class ReviewRequest(BaseModel):
    decision: AnalystDecision
    notes: str | None = None

@app.get("/")
def root():
    return {
        "name": "ASTRA",
        "status": "online",
        "version": "0.2.0",
    }


# ==========================================
# CANONICAL ASSESSMENT
# ==========================================

@app.post("/api/assess")
async def assess_finding(request: AssessmentRequest):
    """
    Run the complete ASTRA pipeline:

    input
        -> enrichment
        -> reasoning
        -> persistence
        -> response
    """

    finding_id = request.finding_id or "ASTRA-API-001"

    try:
        finding = CanonicalFinding(
            finding_id=finding_id,
            title=request.title,
            description=request.description,
            vulnerability=request.vulnerability,
            asset=request.asset,
            threat=request.threat,
            impact=request.impact,
            source_name=request.source_name,
            source_document=request.source_document,
            raw_fields=request.raw_fields,
            extraction_confidence=request.extraction_confidence,
            requires_review=request.requires_review,
        )

    except Exception as error:
        raise HTTPException(
            status_code=400,
            detail={
                "code": "invalid_input",
                "message": str(error),
            },
        ) from error

    result, errors = await assess_canonical_finding(finding)

    return {
        "finding": serialize_finding(result),
        "errors": [
            serialize_error(error)
            for error in errors
        ],
    }


# ==========================================
# GET SAVED FINDING
# ==========================================



@app.post("/api/findings/{finding_id}/review")
def review_finding(
    finding_id: str,
    request: ReviewRequest,
):
    repository = FindingRepository()

    finding = repository.update_review(
        finding_id=finding_id,
        decision=request.decision,
        notes=request.notes,
    )

    if finding is None:
        raise HTTPException(
            status_code=404,
            detail={
                "code": "not_found",
                "message": f"Finding '{finding_id}' was not found.",
            },
        )

    return {
        "finding": serialize_finding(finding),
        "message": "Analyst review saved successfully.",
    }

@app.get("/api/findings")
def list_findings():
    repository = FindingRepository()
    findings = repository.list_all()

    return {
        "count": len(findings),
        "findings": [
            serialize_finding(finding)
            for finding in findings
        ],
    }


@app.get("/api/findings/{finding_id}")
def get_finding(finding_id: str):
    repository = FindingRepository()

    finding = repository.get_canonical(finding_id)

    if finding is None:
        raise HTTPException(
            status_code=404,
            detail={
                "code": "not_found",
                "message": f"Finding '{finding_id}' was not found.",
            },
        )

    return {
        "finding": serialize_finding(finding),
    }


# ==========================================
# EXTERNAL INTELLIGENCE ENDPOINTS
# ==========================================

@app.get("/api/enrichment/cve/{cve_id}")
async def get_cve_enrichment(cve_id: str):
    try:
        return await get_cve(cve_id)

    except AstraError as error:
        status_code = 404 if error.code.value == "not_found" else 502

        raise HTTPException(
            status_code=status_code,
            detail=error.model_dump(),
        ) from error


@app.get("/api/enrichment/epss/{cve_id}")
async def get_epss_enrichment(cve_id: str):
    try:
        return await get_epss(cve_id)

    except AstraError as error:
        status_code = 404 if error.code.value == "not_found" else 502

        raise HTTPException(
            status_code=status_code,
            detail=error.model_dump(),
        ) from error


@app.get("/api/enrichment/kev/{cve_id}")
async def get_kev_enrichment(cve_id: str):
    try:
        return await get_kev(cve_id)

    except AstraError as error:
        status_code = 404 if error.code.value == "not_found" else 502

        raise HTTPException(
            status_code=status_code,
            detail=error.model_dump(),
        ) from error


# ==========================================
# HEALTH
# ==========================================

@app.get("/api/health")
def health():
    return {
        "status": "healthy",
        "service": "ASTRA",
        "pipeline": "canonical",
    }
