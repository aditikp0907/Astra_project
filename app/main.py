from pathlib import Path
from fastapi import FastAPI, HTTPException, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from app.domain.errors.models import AstraError
from app.domain.models.canonical_finding import CanonicalFinding
from app.enrichment.cve_service import get_cve
from app.enrichment.epss_service import get_epss
from app.enrichment.kev_service import get_kev
from app.intelligence.pipeline.service import assess_canonical_finding
from app.persistence.repository import FindingRepository
from app.correlation.service import run_correlation
from app.documents.pdf_service import extract_pdf_text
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



@app.post("/api/findings/correlate")
def correlate_findings():
    try:
        result = run_correlation(threshold=0.75)

        return {
            "status": result.get("status", "completed"),
            "message": (
                "Correlation completed."
                if result.get("status") == "completed"
                else "Correlation service is degraded; existing findings were preserved."
            ),
            "correlation": result,
        }

    except Exception as error:
        return {
            "status": "degraded",
            "message": "Correlation failed safely. Existing findings were preserved.",
            "correlation": {
                "candidate_count": 0,
                "persisted_count": 0,
                "requires_review": True,
            },
            "error": {
                "code": "correlation_error",
                "message": str(error),
            },
        }


@app.get("/api/findings/prioritized")
def list_prioritized_findings():
    repository = FindingRepository()
    findings = repository.list_prioritized()

    return {
        "count": len(findings),
        "ranking": [
            {
                "rank": index,
                "finding": serialize_finding(finding),
            }
            for index, finding in enumerate(findings, start=1)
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
# DOCUMENT UPLOAD
# ==========================================

@app.post("/api/documents/upload")
async def upload_document(file: UploadFile = File(...)):
    if not file.filename:
        raise HTTPException(
            status_code=400,
            detail="Filename is required.",
        )

    if not file.filename.lower().endswith(".pdf"):
        raise HTTPException(
            status_code=400,
            detail="Only PDF files are supported currently.",
        )

    upload_dir = Path("F:/ASTRA/data/uploads")
    upload_dir.mkdir(parents=True, exist_ok=True)

    destination = upload_dir / file.filename

    content = await file.read()
    destination.write_bytes(content)

    try:
        extracted_text = extract_pdf_text(str(destination))
    except Exception as error:
        destination.unlink(missing_ok=True)
        raise HTTPException(
            status_code=500,
            detail=f"Document processing failed: {error}",
        ) from error

    # ==========================================
    # FINDING EXTRACTION
    # ==========================================

    try:
        from app.extraction.finding_parser import extract_findings
        from app.extraction.canonical_adapter import finding_to_canonical

        parsed = extract_findings(extracted_text)

        canonical_findings = finding_to_canonical(
            parsed,
            source_document=file.filename,
        )

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Finding extraction failed: {error}",
        ) from error

    # ==========================================
    # ASTRA ASSESSMENT PIPELINE
    # ==========================================

    assessed_findings = []

    for finding in canonical_findings:
        try:
            result, errors = await assess_canonical_finding(finding)

            assessed_findings.append(
                {
                    "finding": serialize_finding(result),
                    "errors": [
                        serialize_error(error)
                        for error in errors
                    ],
                }
            )

        except Exception as error:
            assessed_findings.append(
                {
                    "finding": serialize_finding(finding),
                    "errors": [
                        {
                            "code": "pipeline_error",
                            "message": str(error),
                        }
                    ],
                }
            )

    # ==========================================
    # RESPONSE
    # ==========================================

    return {
        "filename": file.filename,
        "path": str(destination),
        "text_length": len(extracted_text),
        "findings_found": len(assessed_findings),
        "document_classification": parsed.get(
            "document_classification"
        ),
        "findings": assessed_findings,
    }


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





