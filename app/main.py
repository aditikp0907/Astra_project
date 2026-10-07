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
from app.knowledge.mitre_service import MitreService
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

class MitreMappingRequest(BaseModel):
    technique_id: str
    rationale: str | None = None
    confidence: int = Field(default=100, ge=0, le=100)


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
# MITRE ATT&CK
# ==========================================

@app.get("/api/mitre/techniques/{technique_id}")
def get_mitre_technique(technique_id: str):
    try:
        service = MitreService()
        technique = service.get_technique(technique_id)

        if technique is None:
            raise HTTPException(
                status_code=404,
                detail="MITRE technique not found.",
            )

        return {
            "technique": technique,
        }

    except AstraError as exc:
        if exc.code.value == "invalid_input":
            raise HTTPException(
                status_code=400,
                detail=serialize_error(exc),
            )

        if exc.code.value == "database_error":
            raise HTTPException(
                status_code=503,
                detail=serialize_error(exc),
            )

        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve MITRE technique.",
        )


@app.get("/api/mitre/techniques/{technique_id}/relationships")
def get_mitre_relationships(technique_id: str):
    try:
        service = MitreService()
        relationships = service.get_relationships(technique_id)

        return {
            "technique_id": technique_id.upper(),
            "count": len(relationships),
            "relationships": relationships,
        }

    except AstraError as exc:
        if exc.code.value == "invalid_input":
            raise HTTPException(
                status_code=400,
                detail=serialize_error(exc),
            )

        if exc.code.value == "database_error":
            raise HTTPException(
                status_code=503,
                detail=serialize_error(exc),
            )

        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve MITRE relationships.",
        )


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
# FINDING MITRE EVIDENCE
# ==========================================

@app.post("/api/findings/{finding_id}/mitre")
def set_finding_mitre_mapping(
    finding_id: str,
    request: MitreMappingRequest,
):
    repository = FindingRepository()

    try:
        if not finding_id.strip():
            raise HTTPException(
                status_code=400,
                detail={
                    "code": "invalid_finding_id",
                    "message": "Finding ID is required.",
                },
            )

        technique_id = request.technique_id.strip().upper()

        if not technique_id:
            raise HTTPException(
                status_code=400,
                detail={
                    "code": "invalid_technique_id",
                    "message": "MITRE ATT&CK technique ID is required.",
                },
            )

        service = MitreService()
        technique = service.get_technique(technique_id)

        if technique is None:
            raise HTTPException(
                status_code=404,
                detail={
                    "code": "mitre_technique_not_found",
                    "message": f"MITRE ATT&CK technique '{technique_id}' was not found.",
                    "technique_id": technique_id,
                },
            )

        source_url = f"https://attack.mitre.org/techniques/{technique_id}/"
        source_version = technique.get("version")

        updated = repository.set_mitre_mapping(
            finding_id=finding_id,
            technique_id=technique_id,
            rationale=request.rationale,
            confidence=request.confidence,
            source_url=source_url,
            source_version=source_version,
        )

        if updated is None:
            raise HTTPException(
                status_code=404,
                detail={
                    "code": "not_found",
                    "message": f"Finding '{finding_id}' was not found.",
                },
            )

        return {
            "finding_id": updated.finding_id,
            "attack_technique": technique_id,
            "technique": technique,
            "mapping": {
                "type": "analyst_verified",
                "confidence": request.confidence,
                "rationale": request.rationale,
            },
            "message": "MITRE ATT&CK mapping saved successfully.",
        }

    except HTTPException:
        raise

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={
                "code": "invalid_mitre_mapping",
                "message": str(exc),
            },
        ) from exc

    except AstraError as exc:
        if exc.code.value == "invalid_input":
            raise HTTPException(
                status_code=400,
                detail=serialize_error(exc),
            ) from exc

        if exc.code.value == "database_error":
            raise HTTPException(
                status_code=503,
                detail=serialize_error(exc),
            ) from exc

        raise HTTPException(
            status_code=500,
            detail="Unable to save MITRE ATT&CK mapping.",
        ) from exc

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Unable to save MITRE ATT&CK mapping.",
        ) from exc


@app.get("/api/findings/{finding_id}/mitre")
def get_finding_mitre_evidence(finding_id: str):
    repository = FindingRepository()

    try:
        finding = repository.get_canonical(finding_id)

        if finding is None:
            raise HTTPException(
                status_code=404,
                detail={
                    "code": "not_found",
                    "message": f"Finding '{finding_id}' was not found.",
                },
            )

        technique_id = finding.threat.attack_technique

        if technique_id is None or not technique_id.strip():
            raise HTTPException(
                status_code=404,
                detail={
                    "code": "mitre_mapping_not_available",
                    "message": "No MITRE ATT&CK technique is mapped to this finding.",
                    "finding_id": finding_id,
                },
            )

        service = MitreService()

        technique = service.get_technique(technique_id)

        if technique is None:
            raise HTTPException(
                status_code=404,
                detail={
                    "code": "mitre_technique_not_found",
                    "message": f"MITRE ATT&CK technique '{technique_id}' was not found.",
                    "finding_id": finding_id,
                    "technique_id": technique_id,
                },
            )

        relationships = service.get_relationships(technique_id)

        return {
            "finding_id": finding.finding_id,
            "attack_technique": technique_id.upper(),
            "technique": technique,
            "relationship_count": len(relationships),
            "relationships": relationships,
        }

    except HTTPException:
        raise

    except AstraError as exc:
        if exc.code.value == "invalid_input":
            raise HTTPException(
                status_code=400,
                detail=serialize_error(exc),
            ) from exc

        if exc.code.value == "database_error":
            raise HTTPException(
                status_code=503,
                detail=serialize_error(exc),
            ) from exc

        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve MITRE evidence for the finding.",
        ) from exc

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve MITRE evidence for the finding.",
        ) from exc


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






# ==========================================
# ATTACK PATHS
# ==========================================

class AttackPathRequest(BaseModel):
    finding_id: str
    path_name: str
    source_asset: str | None = None
    target_asset: str | None = None
    attack_stage: str | None = None
    technique_id: str | None = None
    technique_name: str | None = None
    relationship: str | None = None
    evidence: str | None = None
    confidence: float = 0.0


@app.get("/api/attack-paths/{finding_id}")
def get_attack_paths(finding_id: str):
    try:
        return FindingRepository().list_attack_paths(finding_id)
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to load attack paths.",
        )


@app.post("/api/attack-paths")
def add_attack_path(request: AttackPathRequest):
    try:
        return FindingRepository().create_attack_path(
            finding_id=request.finding_id,
            path_name=request.path_name,
            source_asset=request.source_asset,
            target_asset=request.target_asset,
            attack_stage=request.attack_stage,
            technique_id=request.technique_id,
            technique_name=request.technique_name,
            relationship=request.relationship,
            evidence=request.evidence,
            confidence=request.confidence,
        )
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to create attack path.",
        )


@app.delete("/api/attack-paths/{path_id}")
def remove_attack_path(path_id: int):
    try:
        deleted = FindingRepository().delete_attack_path(path_id)

        if not deleted:
            raise HTTPException(
                status_code=404,
                detail="Attack path not found.",
            )

        return {"deleted": True}
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to delete attack path.",
        )

# ==========================================
# REMEDIATION ACTIONS
# ==========================================

class RemediationActionRequest(BaseModel):
    finding_id: str
    action_title: str
    action_description: str | None = None
    remediation_type: str | None = None
    owner: str | None = None
    priority: str = "medium"
    notes: str | None = None


class RemediationActionUpdateRequest(BaseModel):
    status: str
    owner: str | None = None
    notes: str | None = None


@app.get("/api/remediation-actions/{finding_id}")
def get_remediation_actions(finding_id: str):
    try:
        return FindingRepository().list_remediation_actions(finding_id)
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to load remediation actions.",
        )


@app.post("/api/remediation-actions")
def add_remediation_action(request: RemediationActionRequest):
    try:
        return FindingRepository().create_remediation_action(
            finding_id=request.finding_id,
            action_title=request.action_title,
            action_description=request.action_description,
            remediation_type=request.remediation_type,
            owner=request.owner,
            priority=request.priority,
            notes=request.notes,
        )
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to create remediation action.",
        )


@app.patch("/api/remediation-actions/{action_id}")
def edit_remediation_action(
    action_id: int,
    request: RemediationActionUpdateRequest,
):
    try:
        updated = FindingRepository().update_remediation_action(
            action_id=action_id,
            status=request.status,
            owner=request.owner,
            notes=request.notes,
        )

        if updated is None:
            raise HTTPException(
                status_code=404,
                detail="Remediation action not found.",
            )

        return updated
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to update remediation action.",
        )

# ==========================================
# SLA / DUE DATE TRACKING
# ==========================================

class SLARequest(BaseModel):
    finding_id: str
    priority: str
    sla_days: int = 7
    due_date: str | None = None


class SLAStatusRequest(BaseModel):
    status: str
    overdue: bool = False


@app.get("/api/sla/{finding_id}")
def get_finding_sla(finding_id: str):
    try:
        record = FindingRepository().get_sla(finding_id)

        if record is None:
            raise HTTPException(
                status_code=404,
                detail="SLA record not found.",
            )

        return record
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to load SLA.",
        )


@app.post("/api/sla")
def create_or_update_finding_sla(request: SLARequest):
    try:
        return FindingRepository().create_or_update_sla(
            finding_id=request.finding_id,
            priority=request.priority,
            sla_days=request.sla_days,
            due_date=request.due_date,
        )
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to create or update SLA.",
        )


@app.patch("/api/sla/{finding_id}")
def update_finding_sla(
    finding_id: str,
    request: SLAStatusRequest,
):
    try:
        updated = FindingRepository().update_sla_status(
            finding_id=finding_id,
            status=request.status,
            overdue=request.overdue,
        )

        if updated is None:
            raise HTTPException(
                status_code=404,
                detail="SLA record not found.",
            )

        return updated
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to update SLA.",
        )

