import time

_BOOT = time.perf_counter()

import asyncio  # noqa: E402
import hashlib  # noqa: E402
import os  # noqa: E402
from contextlib import asynccontextmanager
from datetime import date, datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

# Load ANTHROPIC_API_KEY etc. before modules that read the environment.
load_dotenv(Path(__file__).resolve().parents[1] / ".env")

from fastapi import BackgroundTasks, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.domain.errors.models import AstraError
from app.domain.models.canonical_finding import CanonicalFinding
from app.enrichment.cve_service import get_cve
from app.enrichment.epss_service import get_epss
from app.enrichment.kev_service import get_kev
from app.intelligence.pipeline.service import assess_canonical_finding
from app.intelligence.enrichment.service import prefetch_intelligence
from app.enrichment.nvd_limiter import nvd_deadline
from app.enrichment import certin
from app.reasoning.engine import MODEL_VERSION, calculate_priority
from app.persistence.repository import (
    FindingRepository,
    carry_over_history,
    finding_fingerprint,
)
from app.persistence.schema import initialize_database
from app.persistence.history import ensure_history_schema, record_history_event
from app.intelligence.refresh import refresh_all, refresh_status, run_schedule
from app.governance.decision_integrity import (
    decision_status,
    record_risk_decision,
    review_decisions,
)
from app.governance.alerts import list_alerts
from app.governance.risk_register_audit import (
    MAX_IMPORT,
    RegisterError,
    audit_register,
    import_entries,
)
from app.knowledge.mitre_service import MitreService
from app.correlation.service import run_correlation
from app.documents.upload_registry import (
    clean_metadata,
    complete_upload,
    list_uploads,
    organisations,
    previous_uploads,
    record_upload,
)
from app.importers.scanners import (
    SUPPORTED_EXTENSIONS as TOOL_EXPORT_EXTENSIONS,
    ImportFormatError,
    detect_format,
    import_scan,
)
from app.documents.pdf_service import (
    OCRUnavailableError,
    extract_pdf_document,
    ocr_status,
)
from app.extraction.ai_extractor import (
    AI_MODEL,
    AIExtractionError,
    ai_extraction_available,
    extract_findings_with_ai,
)
from app.domain.models.enums import AnalystDecision, AstraPriority, FindingStatus
from app.assets.inventory import InvalidAssetContext, list_assets, save_asset_context
from app.demo.service import load_demo, remove_demo
from app.persistence.database import get_connection
from app.diagnostics import record_startup, snapshot, startup_step, step, trace
from app.auth.routes import router as auth_router
from app.sdlc import service as sdlc
from app.sdlc.routes import router as sdlc_router
from app.remediation.routes import router as remediation_router
from app.persistence.deletion_routes import router as deletion_router
from app.remediation.tracker_routes import router as tracker_router
from app.compliance.routes import router as compliance_router
from app.auth import workspaces
from app.auth.service import bootstrap_admin, ensure_auth_schema
from app.security import (
    ALLOWED_ORIGINS,
    SecurityMiddleware,
    audit,
    client_id,
    configure_logging,
    error_log,
    safe_display_name,
    validate_cve_id,
)
from fastapi import Request
from fastapi.concurrency import run_in_threadpool
from uuid import uuid4


@asynccontextmanager
async def lifespan(_app):
    # Scheduled threat-intelligence refresh (ASTRA_REFRESH_HOURS, 0 = off).
    task = asyncio.create_task(run_schedule())
    try:
        yield
    finally:
        task.cancel()


app = FastAPI(
    title="ASTRA",
    description="Adaptive Security Threat Reasoning and Assessment",
    version="0.2.0",
    lifespan=lifespan,
)

# Create ASTRA tables on a fresh install; safe to run on every start.
record_startup("Load ASTRA modules", time.perf_counter() - _BOOT)
with startup_step("Prepare database tables"):
    initialize_database()
with startup_step("Prepare sign-in tables"):
    ensure_auth_schema()
with startup_step("Check first admin account"):
    bootstrap_admin()
with startup_step("Prepare software journey tables"):
    sdlc.ensure_sdlc_schema()
with startup_step("Start CERT-In notes sync (background)"):
    certin.sync_in_background()


# ==========================================
# CORS
# ==========================================

configure_logging()

# Added before CORS so CORS is the outermost layer and also decorates
# responses rejected by the security checks.
app.add_middleware(SecurityMiddleware)


@app.exception_handler(workspaces.WorkspaceDenied)
async def workspace_denied(_request: Request, error: workspaces.WorkspaceDenied):
    return JSONResponse(status_code=403, content={"detail": str(error)})


def _visible(finding_id: str) -> None:
    """With a restricted workspace scope, 404 unless the finding is in it."""
    if workspaces.current_scope() is not None and FindingRepository().get(finding_id) is None:
        raise HTTPException(status_code=404, detail="Finding not found.")


def _row_visible(table: str, row_id: int) -> None:
    """_visible() for the finding an attack path or remediation action belongs to."""
    if workspaces.current_scope() is None:
        return
    from app.persistence.database import get_connection

    # Table names come only from the two fixed callers below.
    with get_connection() as connection:
        row = connection.execute(f"SELECT finding_id FROM {table} WHERE id = ?", (row_id,)).fetchone()  # nosec B608
    if row is not None:
        _visible(row["finding_id"])


app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Content-Type", "Authorization"],
    expose_headers=["X-Request-ID"],
)


app.include_router(auth_router)
app.include_router(sdlc_router)
app.include_router(remediation_router)
app.include_router(deletion_router)
app.include_router(tracker_router)
app.include_router(compliance_router)


# ==========================================
# API REQUEST MODELS
# ==========================================

class ApiModel(BaseModel):
    """Base for request bodies: bounded, trimmed strings (OWASP A03/A04)."""

    model_config = ConfigDict(str_max_length=5000, str_strip_whitespace=True)


class MitreMappingRequest(ApiModel):
    technique_id: str
    rationale: str | None = None
    confidence: int = Field(default=100, ge=0, le=100)


class AssessmentRequest(ApiModel):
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
    """Client-safe error: raw exception text stays in the server log."""
    data = error.model_dump()
    details = dict(data.get("details") or {})
    internal = details.pop("error", None)
    if internal:
        error_log.warning(
            "pipeline error code=%s source=%s detail=%s",
            data.get("code"),
            data.get("source"),
            internal,
        )
    data["details"] = details
    return data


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


class ReviewRequest(ApiModel):
    decision: AnalystDecision
    notes: str | None = None
    # Required when the analyst changes the priority ("modify").
    priority: AstraPriority | None = None


class StatusRequest(ApiModel):
    status: FindingStatus
    note: str | None = None


class AssetContextRequest(ApiModel):
    asset_name: str | None = None
    asset_ip: str | None = None
    internet_facing: bool | None = None
    criticality: str | None = None
    data_sensitivity: str | None = None
    owner: str | None = None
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
async def assess_finding(request: AssessmentRequest, http_request: Request):
    """
    Run the complete ASTRA pipeline:

    input
        -> enrichment
        -> reasoning
        -> persistence
        -> response
    """

    # A fixed fallback ID would make every ID-less request overwrite the
    # same stored finding.
    finding_id = request.finding_id or f"ASTRA-API-{uuid4().hex[:12].upper()}"

    # Organisation and the person who entered the finding, cleaned the same
    # way as report uploads. The entry time is set here, not by the client.
    raw_fields = dict(request.raw_fields)
    entry = clean_metadata(
        {
            "organisation": raw_fields.get("organisation"),
            "engagement": raw_fields.get("engagement"),
            "uploaded_by": raw_fields.get("entered_by"),
        }
    )
    signed_in = getattr(http_request.state, "user", None)
    if signed_in:
        entry["uploaded_by"] = signed_in["display_name"]
    workspaces.require(entry["organisation"])
    for key, value in (
        ("organisation", entry["organisation"]),
        ("engagement", entry["engagement"]),
        ("entered_by", entry["uploaded_by"]),
    ):
        if value:
            raw_fields[key] = value
        else:
            raw_fields.pop(key, None)
    if entry["uploaded_by"]:
        raw_fields["entered_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        audit(
            http_request,
            "manual_finding",
            finding_id=finding_id,
            organisation=entry["organisation"],
            entered_by=entry["uploaded_by"],
        )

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
            raw_fields=raw_fields,
            extraction_confidence=request.extraction_confidence,
            requires_review=request.requires_review,
        )

    except ValidationError as error:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "invalid_input",
                "message": "The finding contains invalid fields.",
                "fields": [
                    {
                        "field": ".".join(str(part) for part in item["loc"]),
                        "problem": item["msg"],
                    }
                    for item in error.errors()
                ],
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
    if request.decision == AnalystDecision.MODIFY:
        if request.priority is None:
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "priority_required",
                    "message": "Choose the priority you are changing this finding to.",
                },
            )
        if not (request.notes or "").strip():
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "reason_required",
                    "message": "Explain why the priority is being changed.",
                },
            )

    repository = FindingRepository()

    finding = repository.update_review(
        finding_id=finding_id,
        decision=request.decision,
        notes=request.notes,
        priority=request.priority,
    )

    if finding is None:
        raise HTTPException(
            status_code=404,
            detail={
                "code": "not_found",
                "message": f"Finding '{finding_id}' was not found.",
            },
        )

    # The pair (ASTRA priority, analyst priority) is the ground truth for
    # evaluating the model against expert judgement.
    astra_priority = (
        finding.assessment.priority.value if finding.assessment.priority else None
    )
    ensure_history_schema()
    record_history_event(
        finding_id=finding_id,
        event_type="analyst_review",
        previous_score=finding.assessment.astra_score,
        new_score=finding.assessment.astra_score,
        previous_priority=astra_priority,
        new_priority=(
            request.priority.value if request.priority else astra_priority
        ),
        decision=request.decision.value,
        reason=request.notes,
        metadata={
            "astra_priority": astra_priority,
            "analyst_priority": request.priority.value if request.priority else None,
            "model_version": finding.assessment.model_version,
        },
    )

    return {
        "finding": serialize_finding(finding),
        "message": "Analyst review saved successfully.",
    }

@app.patch("/api/findings/{finding_id}/status")
def update_finding_status(finding_id: str, request: StatusRequest):
    """Move a finding through open -> in progress -> remediated (or false positive)."""
    repository = FindingRepository()
    previous = repository.get_canonical(finding_id)

    if previous is None:
        raise HTTPException(
            status_code=404,
            detail={
                "code": "not_found",
                "message": f"Finding '{finding_id}' was not found.",
            },
        )

    finding = repository.set_status(finding_id, request.status)
    priority = (
        finding.assessment.priority.value if finding.assessment.priority else None
    )
    ensure_history_schema()
    record_history_event(
        finding_id=finding_id,
        event_type="status_change",
        previous_score=finding.assessment.astra_score,
        new_score=finding.assessment.astra_score,
        previous_priority=priority,
        new_priority=priority,
        decision=request.status.value,
        reason=request.note,
        metadata={"from": previous.status.value, "to": request.status.value},
    )

    return {"finding": serialize_finding(finding)}


# ==========================================
# DEMO ENVIRONMENT
# ==========================================

@app.post("/api/demo/load")
async def demo_load():
    """
    Load the fictional demo organisation (real CVEs, fictional context) and
    start a threat-intelligence refresh so live evidence fills in.
    """
    workspaces.require_unrestricted("load the demo environment")
    result = await load_demo()
    if not refresh_status()["running"]:
        task = asyncio.create_task(refresh_all())
        _background_tasks.add(task)
        task.add_done_callback(_background_tasks.discard)
    return {**result, "refresh": "started"}


@app.delete("/api/demo")
def demo_remove():
    """Remove the demo organisation and everything recorded about it."""
    workspaces.require_unrestricted("remove the demo environment")
    return remove_demo()


# ==========================================
# ASSET INVENTORY
# ==========================================

@app.get("/api/assets")
def get_assets():
    """Assets with their organisational context and current risk."""
    assets = list_assets(FindingRepository().list_all())
    if workspaces.current_scope() is not None:
        # Inventory records without findings in the user's workspaces are not theirs to see.
        assets = [asset for asset in assets if asset["finding_count"] > 0]
    return {"count": len(assets), "assets": assets}


@app.put("/api/assets/{asset_key}")
def put_asset_context(asset_key: str, request: AssetContextRequest):
    """
    Record an asset's context (exposure, criticality, data sensitivity).

    Applies to every finding on the asset and re-scores them; empty values
    mean unknown.
    """
    if workspaces.current_scope() is not None:
        _asset_in_scope(asset_key)
    try:
        return save_asset_context(
            asset_key,
            FindingRepository(),
            **request.model_dump(),
        )
    except InvalidAssetContext as error:
        raise HTTPException(
            status_code=422,
            detail={"code": "invalid_asset_context", "message": str(error)},
        ) from error


def _asset_in_scope(key: str) -> None:
    """A restricted user may change an asset only when every finding on it is in their workspaces."""
    from app.assets.inventory import asset_key as key_of

    wanted = (key or "").strip().lower()
    if wanted not in {key_of(f.asset) for f in FindingRepository().list_all()}:
        raise HTTPException(status_code=404, detail="Asset not found.")
    with workspaces.unscoped():
        shared = [f for f in FindingRepository().list_all() if key_of(f.asset) == wanted]
    if any(not workspaces.allows(f.raw_fields.get("organisation")) for f in shared):
        raise workspaces.WorkspaceDenied("This asset also has findings in another workspace. Ask an admin to change it.")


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
    workspaces.require_unrestricted("correlate findings across all workspaces")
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

    except Exception:
        error_log.exception("correlation failed")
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
                "message": "Correlation is temporarily unavailable.",
            },
        }


@app.post("/api/findings/reassess")
def reassess_findings():
    """
    Re-run the current scoring model on every stored finding.

    Uses stored evidence only (no new enrichment). Score changes are
    recorded in prioritisation history so model updates stay auditable.
    """
    _ensure_decision_lab_schema()

    repository = FindingRepository()
    results = []
    failed = []

    for finding in repository.list_all():
        previous_score = finding.assessment.astra_score
        previous_priority = (
            finding.assessment.priority.value
            if finding.assessment.priority
            else None
        )
        previous_version = finding.assessment.model_version

        try:
            finding.assessment = calculate_priority(finding)
            repository.save(finding)
        except Exception:
            error_log.exception("reassessment failed finding=%s", finding.finding_id)
            failed.append(
                {
                    "finding_id": finding.finding_id,
                    "error": "Re-assessment failed; see server log.",
                }
            )
            continue

        new_priority = finding.assessment.priority.value
        changed = (
            previous_score != finding.assessment.astra_score
            or previous_priority != new_priority
        )

        if changed:
            try:
                _decision_lab_history(
                    finding_id=finding.finding_id,
                    event_type="model_reassessment",
                    previous_score=previous_score,
                    new_score=finding.assessment.astra_score,
                    previous_priority=previous_priority,
                    new_priority=new_priority,
                    reason=(
                        f"Re-assessed with ASTRA scoring model "
                        f"{finding.assessment.model_version}"
                    ),
                    metadata={
                        "previous_model_version": previous_version,
                        "model_version": finding.assessment.model_version,
                    },
                )
            except Exception:
                error_log.exception(
                    "history not recorded finding=%s", finding.finding_id
                )
                failed.append(
                    {
                        "finding_id": finding.finding_id,
                        "error": "History not recorded; see server log.",
                    }
                )

        results.append(
            {
                "finding_id": finding.finding_id,
                "previous_score": previous_score,
                "new_score": finding.assessment.astra_score,
                "previous_priority": previous_priority,
                "new_priority": new_priority,
                "changed": changed,
            }
        )

    return {
        "model_version": MODEL_VERSION,
        "reassessed": len(results),
        "changed": sum(1 for item in results if item["changed"]),
        "failed": failed,
        "results": results,
    }


_background_tasks: set[asyncio.Task] = set()


@app.post("/api/intelligence/refresh", status_code=202)
async def refresh_intelligence():
    """
    Start re-enriching and re-scoring every finding with a CVE.

    Runs in the background (it is rate-limited by NVD); poll
    GET /api/intelligence/status for progress and results.
    """
    if refresh_status()["running"]:
        return {"status": "already_running", **refresh_status()}

    task = asyncio.create_task(refresh_all())
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)
    return {"status": "started"}


@app.get("/api/intelligence/status")
def intelligence_status():
    return refresh_status()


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
        return await get_cve(validate_cve_id(cve_id))

    except AstraError as error:
        status_code = 404 if error.code.value == "not_found" else 502

        raise HTTPException(
            status_code=status_code,
            detail=error.model_dump(),
        ) from error


@app.get("/api/enrichment/epss/{cve_id}")
async def get_epss_enrichment(cve_id: str):
    try:
        return await get_epss(validate_cve_id(cve_id))

    except AstraError as error:
        status_code = 404 if error.code.value == "not_found" else 502

        raise HTTPException(
            status_code=status_code,
            detail=error.model_dump(),
        ) from error


@app.get("/api/enrichment/kev/{cve_id}")
async def get_kev_enrichment(cve_id: str):
    try:
        return await get_kev(validate_cve_id(cve_id))

    except AstraError as error:
        status_code = 404 if error.code.value == "not_found" else 502

        raise HTTPException(
            status_code=status_code,
            detail=error.model_dump(),
        ) from error


# ==========================================
# DOCUMENT UPLOAD
# ==========================================

MAX_UPLOAD_BYTES = 25 * 1024 * 1024


@app.post("/api/documents/upload")
async def upload_document(
    request: Request,
    background: BackgroundTasks,
    file: UploadFile = File(...),
    extraction: str = "auto",
    organisation: str | None = Form(None),
    engagement: str | None = Form(None),
    uploaded_by: str | None = Form(None),
    assessor: str | None = Form(None),
    test_date: str | None = Form(None),
    notes: str | None = Form(None),
    include_informational: bool = Form(False),
    product: str | None = Form(None),
    product_version: str | None = Form(None),
    build: str | None = Form(None),
    sdlc_stage: str | None = Form(None),
):
    """Upload wrapper: times every step (debug mode shows them)."""
    workspaces.require(organisation)
    with trace("Report upload", file=safe_display_name(file.filename or "")) as timings:
        result = await _upload_document(
            request, file, extraction, organisation, engagement,
            uploaded_by, assessor, test_date, notes, include_informational,
            product, product_version, build, sdlc_stage,
        )
    result["timings"] = timings.to_dict()
    deferred = result.pop("_deferred", [])
    if deferred:
        background.add_task(complete_deferred_enrichment, deferred)
    return result


async def _upload_document(
    request: Request,
    file: UploadFile = File(...),
    extraction: str = "auto",
    organisation: str | None = Form(None),
    engagement: str | None = Form(None),
    uploaded_by: str | None = Form(None),
    assessor: str | None = Form(None),
    test_date: str | None = Form(None),
    notes: str | None = Form(None),
    include_informational: bool = False,
    product: str | None = None,
    product_version: str | None = None,
    build: str | None = None,
    sdlc_stage: str | None = None,
):
    """
    Accepts a PDF report or a VAPT tool's native export (Nessus, OpenVAS,
    Burp, ZAP, Nuclei, Nmap, CSV); see app/importers/scanners.py.

    extraction (PDF only):
        auto  - AI extraction when configured, otherwise rule-based
        ai    - AI extraction only (fails if unavailable)
        rules - rule-based parser only
    """
    extraction = extraction.strip().lower()

    if extraction not in {"auto", "ai", "rules"}:
        raise HTTPException(
            status_code=400,
            detail="extraction must be 'auto', 'ai' or 'rules'.",
        )

    if extraction == "ai" and not ai_extraction_available():
        raise HTTPException(
            status_code=503,
            detail=(
                "AI extraction is not configured. Set ANTHROPIC_API_KEY "
                "in the .env file and restart ASTRA."
            ),
        )

    if not file.filename:
        raise HTTPException(
            status_code=400,
            detail="Filename is required.",
        )

    # Optional: which product version this report tested (software journey).
    product = " ".join((product or "").split()) or None
    product_version = " ".join((product_version or "").split()) or None
    if bool(product) != bool(product_version):
        raise HTTPException(
            status_code=400,
            detail="Give both the product and its version, or neither.",
        )
    if sdlc_stage:
        try:
            sdlc._stage(sdlc_stage)
        except sdlc.SdlcError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error

    lower_name = file.filename.lower()
    if not lower_name.endswith((".pdf", *TOOL_EXPORT_EXTENSIONS)):
        raise HTTPException(
            status_code=400,
            detail=(
                "Upload a PDF report or a tool export (.nessus, .xml, .json, "
                ".jsonl or .csv)."
            ),
        )

    # The client filename is for display only. It is never used as a path,
    # which prevents path traversal ("../../x.pdf", "C:\\x.pdf").
    display_name = safe_display_name(file.filename)

    # Read in chunks with a hard cap instead of loading any size into memory.
    content = bytearray()
    while chunk := await file.read(1024 * 1024):
        content.extend(chunk)
        if len(content) > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=413,
                detail=(
                    f"The file exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB "
                    "upload limit."
                ),
            )

    # The content decides what the file is, not its name.
    is_pdf = bytes(content[:5]) == b"%PDF-"
    tool_format = None if is_pdf else detect_format(bytes(content))
    if not is_pdf and tool_format is None:
        raise HTTPException(
            status_code=400,
            detail=(
                "The file is neither a PDF nor a recognised tool export. ASTRA "
                "reads Nessus (.nessus or CSV), OpenVAS/Greenbone XML, Burp "
                "Suite XML, OWASP ZAP XML/JSON, Nuclei JSON/JSONL, Nmap XML "
                "and Qualys-style CSV."
            ),
        )

    upload_dir = Path(__file__).resolve().parents[1] / "data" / "uploads"
    upload_dir.mkdir(parents=True, exist_ok=True)

    document_id = uuid4().hex
    # Stored under a generated name; the extension only records the kind.
    suffix = ".pdf" if is_pdf else {"csv": ".csv", "nuclei": ".json"}.get(tool_format, ".xml")
    if tool_format == "zap" and bytes(content).lstrip()[:1] in (b"{", b"["):
        suffix = ".json"
    destination = upload_dir / f"{document_id}{suffix}"
    destination.write_bytes(content)

    # Who brought the report in, for which organisation and engagement.
    metadata = clean_metadata(
        {
            "organisation": organisation,
            "engagement": engagement,
            "uploaded_by": uploaded_by,
            "assessor": assessor,
            "test_date": test_date,
            "notes": notes,
        }
    )
    # With sign-in on, the uploader is the signed-in account, not a name
    # typed into the form.
    signed_in = getattr(request.state, "user", None)
    if signed_in:
        metadata["uploaded_by"] = signed_in["display_name"]
    sha256 = hashlib.sha256(content).hexdigest()
    seen_before = previous_uploads(sha256)
    uploaded_at = record_upload(
        document_id=document_id,
        filename=display_name,
        sha256=sha256,
        size_bytes=len(content),
        metadata=metadata,
        client=client_id(request),
    )

    audit(
        request,
        "document_upload",
        document_id=document_id,
        filename=display_name,
        bytes=len(content),
        sha256=sha256,
        organisation=metadata["organisation"],
        engagement=metadata["engagement"],
        uploaded_by=metadata["uploaded_by"],
        extraction=extraction if is_pdf else f"import:{tool_format}",
    )

    parsed = None
    if not is_pdf:
        # A tool export is already structured: no OCR, no text reading.
        try:
            with step(f"Read {tool_format} export"):
                parsed = import_scan(
                    bytes(content), include_informational=include_informational
                )
        except ImportFormatError as error:
            destination.unlink(missing_ok=True)
            complete_upload(document_id, status="failed")
            raise HTTPException(status_code=422, detail=str(error)) from error
        document = {"text": "", "page_count": None, "ocr_pages": [], "warnings": []}
        extracted_text = ""
    else:
        try:
            # PDF parsing and OCR are CPU-bound; keep the event loop free.
            with step("Read PDF text (and OCR)"):
                document = await run_in_threadpool(
                    extract_pdf_document, str(destination)
                )
            extracted_text = document["text"]
        except OCRUnavailableError as error:
            destination.unlink(missing_ok=True)
            complete_upload(document_id, status="failed")
            raise HTTPException(status_code=422, detail=str(error)) from error
        except ValueError as error:
            destination.unlink(missing_ok=True)
            complete_upload(document_id, status="failed")
            raise HTTPException(
                status_code=422,
                detail=f"The PDF could not be read: {error}",
            ) from error
        except Exception as error:
            destination.unlink(missing_ok=True)
            complete_upload(document_id, status="failed")
            error_log.exception("pdf processing failed document=%s", document_id)
            raise HTTPException(
                status_code=422,
                detail=(
                    "The PDF could not be read. It may be damaged, encrypted or "
                    "an unsupported format."
                ),
            ) from error

    # ==========================================
    # FINDING EXTRACTION
    # ==========================================

    extraction_method = "rules" if is_pdf else "import"
    extraction_model = parsed.get("tool_name") if parsed else None
    extraction_warnings: list[str] = list(document.get("warnings", []))
    if parsed:
        extraction_warnings.extend(parsed.get("warnings", []))

    if is_pdf and not extracted_text.strip():
        extraction_warnings.append(
            "No text could be read from this PDF, even with OCR."
        )

    if is_pdf and (extraction == "ai" or (
        extraction == "auto" and ai_extraction_available()
    )):
        try:
            with step("Find findings (AI)"):
                parsed = await extract_findings_with_ai(extracted_text)
            extraction_method = "ai"
            extraction_model = parsed.get("model")
            extraction_warnings.extend(parsed.get("warnings", []))

        except AIExtractionError as error:
            if extraction == "ai":
                raise HTTPException(
                    status_code=502,
                    detail=f"AI extraction failed: {error}",
                ) from error

            extraction_warnings.append(
                f"AI extraction unavailable ({error}); "
                "used the rule-based parser instead."
            )

    try:
        from app.extraction.finding_parser import extract_findings
        from app.extraction.canonical_adapter import finding_to_canonical

        if parsed is None:
            with step("Find findings (rule-based reader)"):
                parsed = extract_findings(extracted_text)
            extraction_warnings.extend(parsed.get("warnings", []))

        canonical_findings = finding_to_canonical(
            parsed,
            source_document=display_name,
        )

        upload_context = {
            "document_id": document_id,
            "uploaded_at": uploaded_at,
            **{key: value for key, value in metadata.items() if key != "notes"},
        }
        for finding in canonical_findings:
            finding.raw_fields.update(upload_context)
            # Every upload a finding came from, so deleting one report keeps
            # findings another report also contains.
            finding.raw_fields["document_ids"] = [document_id]

        # Uploading the same report again must not double-count its
        # findings: a finding already stored (same title, CVEs and asset)
        # is updated in place and keeps its analyst review and status.
        repository = FindingRepository()
        with step("Match against earlier uploads"):
            existing = repository.index_by_fingerprint()
        updated_ids: set[str] = set()
        for finding in canonical_findings:
            match = existing.get(finding_fingerprint(finding))
            if match is not None and match.finding_id not in updated_ids:
                carry_over_history(match, finding)
                earlier = match.raw_fields.get("document_ids") or [match.raw_fields.get("document_id")]
                finding.raw_fields["document_ids"] = list(dict.fromkeys(
                    [doc for doc in earlier if doc] + [document_id]
                ))
                # Details this upload left blank keep their earlier value.
                for key in ("organisation", "engagement", "assessor", "test_date"):
                    if not finding.raw_fields.get(key) and match.raw_fields.get(key):
                        finding.raw_fields[key] = match.raw_fields[key]
                # Keep who first reported it; this upload is the latest.
                finding.raw_fields["first_uploaded_at"] = (
                    match.raw_fields.get("first_uploaded_at")
                    or match.raw_fields.get("uploaded_at")
                )
                finding.raw_fields["first_uploaded_by"] = (
                    match.raw_fields.get("first_uploaded_by")
                    or match.raw_fields.get("uploaded_by")
                )
                updated_ids.add(finding.finding_id)

    except Exception as error:
        complete_upload(document_id, status="failed")
        error_log.exception("finding extraction failed document=%s", document_id)
        raise HTTPException(
            status_code=500,
            detail="Findings could not be extracted from this document.",
        ) from error

    # ==========================================
    # ASTRA ASSESSMENT PIPELINE
    # ==========================================

    # KEV catalog and EPSS for every CVE in the report, fetched once.
    report_cves = [
        cve
        for finding in canonical_findings
        for cve in (finding.raw_fields.get("cves") or [finding.vulnerability.cve_id])
        if cve
    ]
    try:
        await prefetch_intelligence(report_cves)
    except Exception:
        error_log.exception("intelligence prefetch failed document=%s", document_id)

    # Findings are assessed in parallel. NVD allows few requests without an
    # API key; lookups that would wait past the budget are completed in the
    # background after the response (see complete_deferred_enrichment).
    semaphore = asyncio.Semaphore(ASSESS_CONCURRENCY)

    async def assess_one(finding):
        async with semaphore:
            try:
                with step(f"Assess: {(finding.title or finding.finding_id)[:60]}"):
                    result, errors = await assess_canonical_finding(finding)
                return {
                    "finding": serialize_finding(result),
                    "errors": [serialize_error(error) for error in errors],
                    "updated_existing": finding.finding_id in updated_ids,
                    "_deferred": any(
                        (error.details or {}).get("deferred") for error in errors
                    ),
                }
            except Exception:
                error_log.exception(
                    "assessment pipeline failed finding=%s", finding.finding_id
                )
                return {
                    "finding": serialize_finding(finding),
                    "errors": [
                        {
                            "code": "pipeline_error",
                            "message": "Assessment failed for this finding; "
                            "it was kept for analyst review.",
                        }
                    ],
                    "_deferred": False,
                }

    with nvd_deadline(nvd_upload_budget()):
        assessed_findings = list(
            await asyncio.gather(*(assess_one(finding) for finding in canonical_findings))
        )
    deferred_ids = [
        item["finding"]["finding_id"] for item in assessed_findings if item.pop("_deferred")
    ]
    if deferred_ids:
        extraction_warnings.append(
            f"NVD details for {len(deferred_ids)} finding"
            f"{'s are' if len(deferred_ids) != 1 else ' is'} still arriving (NVD limits "
            "requests without an API key); they are added in the background within a "
            "few minutes and the scores are refreshed automatically. An NVD_API_KEY avoids the wait."
        )

    # ==========================================
    # SOFTWARE JOURNEY
    # ==========================================

    software = None
    if product and product_version:
        try:
            with step("Compare with the previous version"):
                software = await run_in_threadpool(
                    lambda: sdlc.link_upload(
                        product=product,
                        organisation=metadata.get("organisation"),
                        version=product_version,
                        build=build,
                        stage=sdlc_stage,
                        finding_ids=[
                            item["finding"]["finding_id"] for item in assessed_findings
                        ],
                        uploaded_by=metadata.get("uploaded_by"),
                    )
                )
        except Exception:
            error_log.exception("software journey link failed document=%s", document_id)
            extraction_warnings.append(
                "The findings were saved, but could not be linked to the product version."
            )

    # ==========================================
    # RESPONSE
    # ==========================================

    complete_upload(
        document_id,
        status="completed",
        page_count=document.get("page_count"),
        ocr_pages=len(document.get("ocr_pages", [])),
        extraction_method=extraction_method,
        findings_found=len(assessed_findings),
        findings_new=len(assessed_findings) - len(updated_ids),
        findings_updated=len(updated_ids),
    )

    if seen_before:
        first = seen_before[0]
        times = len(seen_before)
        extraction_warnings.insert(
            0,
            f"This exact file was uploaded before ({times} time"
            f"{'s' if times > 1 else ''}), first on {first['uploaded_at'][:10]}"
            + (f" by {first['uploaded_by']}" if first.get("uploaded_by") else "")
            + ".",
        )

    return {
        "filename": display_name,
        "document_id": document_id,
        "upload": {
            **metadata,
            "uploaded_at": uploaded_at,
            "sha256": sha256,
            "previous_uploads": len(seen_before),
        },
        "text_length": len(extracted_text) if is_pdf else len(content),
        "source_tool": parsed.get("tool_name"),
        "page_count": document.get("page_count"),
        "ocr_pages": document.get("ocr_pages", []),
        "ocr_engine": document.get("ocr_engine"),
        "segmentation": parsed.get("segmentation"),
        "findings_found": len(assessed_findings),
        "updated_existing": len(updated_ids),
        "document_classification": parsed.get(
            "document_classification"
        ),
        "extraction_method": extraction_method,
        "extraction_model": extraction_model,
        "extraction_warnings": extraction_warnings,
        "findings": assessed_findings,
        "software": software,
        "nvd_pending": len(deferred_ids),
        "_deferred": deferred_ids,
    }


# Findings assessed at once during an upload.
ASSESS_CONCURRENCY = 8


def nvd_upload_budget() -> float:
    """Seconds an upload may wait for NVD before deferring lookups (ASTRA_NVD_UPLOAD_WAIT)."""
    try:
        return max(0.0, float(os.getenv("ASTRA_NVD_UPLOAD_WAIT", "15")))
    except ValueError:
        return 15.0


async def complete_deferred_enrichment(finding_ids: list[str]) -> None:
    """
    After an upload: fetch the NVD details that were deferred, waiting for
    NVD's rate limit, and re-score those findings. Analyst reviews made
    meanwhile are kept (the refresh applies evidence to the current record).
    """
    from app.intelligence.refresh import _refresh_one

    repository = FindingRepository()
    with trace("Complete deferred NVD lookups", findings=len(finding_ids)):
        for finding_id in finding_ids:
            finding = repository.get_canonical(finding_id)
            if finding is None or not finding.is_active:
                continue
            try:
                with step(f"Complete: {(finding.title or finding_id)[:60]}"):
                    await _refresh_one(repository, finding)
            except Exception:
                error_log.exception("deferred enrichment failed finding=%s", finding_id)


@app.get("/api/uploads")
def get_uploads(organisation: str | None = None, limit: int = 200):
    """The upload register: who uploaded which report, for which organisation."""
    return {"uploads": list_uploads(organisation, limit)}


@app.get("/api/organisations")
def get_organisations():
    return {"organisations": organisations()}


@app.get("/api/debug/timings")
def debug_timings():
    """Start-up timings and the most recent timed operations."""
    return snapshot()


@app.get("/api/ai/status")
def ai_status():
    return {
        "ai_extraction_available": ai_extraction_available(),
        "model": AI_MODEL,
    }


# ==========================================
# RISK REGISTER AUDIT
# ==========================================

MAX_REGISTER_BYTES = 2 * 1024 * 1024
SAMPLE_REGISTER = (
    Path(__file__).resolve().parents[1] / "data" / "samples" / "sample_risk_register.csv"
)


class RegisterEntry(ApiModel):
    cve_id: str = Field(max_length=20)
    asset: str | None = Field(default=None, max_length=200)
    title: str | None = Field(default=None, max_length=300)
    decision: str | None = Field(default=None, max_length=20)
    decision_date: str | None = Field(default=None, max_length=10)
    expiry_date: str | None = Field(default=None, max_length=10)
    reason: str | None = Field(default=None, max_length=1000)


class RegisterImportRequest(ApiModel):
    entries: list[RegisterEntry] = Field(min_length=1, max_length=MAX_IMPORT)


@app.post("/api/audit/risk-register")
async def audit_risk_register(file: UploadFile = File(...)):
    """
    Check a risk register (CSV of accepted/deferred CVEs) against CISA KEV
    and FIRST EPSS. Nothing is stored; use the import endpoint to track
    entries in ASTRA.
    """
    name = (file.filename or "").lower()
    if not name.endswith((".csv", ".txt")):
        raise HTTPException(
            status_code=400,
            detail="Upload the risk register as a .csv file.",
        )

    content = bytearray()
    while chunk := await file.read(256 * 1024):
        content.extend(chunk)
        if len(content) > MAX_REGISTER_BYTES:
            raise HTTPException(
                status_code=413,
                detail="The risk register exceeds the 2 MB limit.",
            )

    try:
        return await audit_register(bytes(content))
    except RegisterError as error:
        raise HTTPException(status_code=400, detail=str(error))


@app.get("/api/audit/sample-register")
def sample_risk_register():
    """A sample register: fictional organisation, real CVEs."""
    return PlainTextResponse(
        SAMPLE_REGISTER.read_text(encoding="utf-8"),
        media_type="text/csv",
    )


@app.post("/api/audit/risk-register/import")
async def import_risk_register(request: RegisterImportRequest):
    """Track audited entries as findings; stale decisions are flagged."""
    workspaces.require_unrestricted("track a risk register")
    return await import_entries(
        [entry.model_dump() for entry in request.entries]
    )


# ==========================================
# HEALTH
# ==========================================

@app.get("/api/health")
def health():
    """Real component checks, so the UI never shows a status it has not verified."""
    components = {}

    try:
        with get_connection() as connection:
            rows = connection.execute(
                "SELECT status, COUNT(*) AS n FROM findings GROUP BY status"
            ).fetchall()
        counts = {row["status"]: row["n"] for row in rows}
        components["database"] = {
            "status": "healthy",
            "findings": sum(counts.values()),
            "open_findings": counts.get("open", 0) + counts.get("in_progress", 0),
        }
    except Exception:
        error_log.exception("health: database check failed")
        components["database"] = {"status": "unavailable"}

    refresh = refresh_status()
    components["intelligence_refresh"] = {
        "status": "running" if refresh["running"] else "idle",
        "schedule_hours": refresh["schedule_hours"],
        "last_finished": refresh["last_finished"],
        "last_result": refresh["last_result"],
    }
    components["scoring_model"] = {"status": "healthy", "version": MODEL_VERSION}
    cert = certin.status()
    components["certin"] = {
        "status": "disabled" if not cert["enabled"] else ("healthy" if cert["notes"] else ("syncing" if cert["running"] else "empty")),
        "notes": cert["notes"],
        "cves": cert["cves"],
        "synced_at": cert["synced_at"],
        "error": cert["error"],
    }

    ocr = ocr_status()
    components["document_ocr"] = {
        "status": (
            "healthy"
            if ocr["available"]
            else "disabled" if ocr.get("disabled") else "unavailable"
        ),
        "engine": ocr["engine"],
    }
    components["ai_extraction"] = {
        "status": "healthy" if ai_extraction_available() else "disabled",
        "model": AI_MODEL if ai_extraction_available() else None,
    }

    healthy = components["database"]["status"] == "healthy"
    return {
        "status": "healthy" if healthy else "degraded",
        "service": "ASTRA",
        "version": app.version,
        "pipeline": "canonical",
        "components": components,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }







# ==========================================
# DECISION LAB
# ==========================================

class DecisionLabWhatIfRequest(ApiModel):
    internet_facing: bool | None = None
    asset_criticality: str | None = None
    data_sensitivity: str | None = None
    confidentiality: str | None = None
    integrity: str | None = None
    availability: str | None = None


class DecisionLabAcceptanceRequest(ApiModel):
    decision: str
    reason: str
    expiry_date: str | None = None


# History storage lives in app.persistence.history; these names are kept
# for the endpoints below.
_ensure_decision_lab_schema = ensure_history_schema
_decision_lab_history = record_history_event


@app.post("/api/decision-lab/what-if/{finding_id}")
def decision_lab_what_if(
    finding_id: str,
    request: DecisionLabWhatIfRequest,
):
    import copy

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

    original_score = finding.assessment.astra_score
    original_priority = (
        finding.assessment.priority.value
        if finding.assessment.priority
        else None
    )

    simulated = copy.deepcopy(finding)

    if request.internet_facing is not None:
        simulated.asset.internet_facing = request.internet_facing

    if request.asset_criticality is not None:
        simulated.asset.criticality = request.asset_criticality

    if request.data_sensitivity is not None:
        simulated.asset.data_sensitivity = request.data_sensitivity

    if request.confidentiality is not None:
        simulated.impact.confidentiality = request.confidentiality

    if request.integrity is not None:
        simulated.impact.integrity = request.integrity

    if request.availability is not None:
        simulated.impact.availability = request.availability

    # Reasoning only: the full pipeline would re-enrich and persist the
    # simulated finding, overwriting the real one.
    errors = []
    assessed = simulated
    assessed.assessment = calculate_priority(simulated)

    simulated_score = assessed.assessment.astra_score

    simulated_priority = (
        assessed.assessment.priority.value
        if assessed.assessment.priority
        else None
    )

    cvss_original = finding.vulnerability.cvss_score
    cvss_simulated = assessed.vulnerability.cvss_score

    if cvss_original != cvss_simulated:
        raise HTTPException(
            status_code=500,
            detail={
                "code": "cvss_integrity_error",
                "message": "What-If simulation altered the authoritative CVSS value.",
            },
        )

    return {
        "finding_id": finding_id,
        "persisted": False,
        "current": {
            "astra_score": original_score,
            "priority": original_priority,
            "cvss_score": cvss_original,
        },
        "simulated": {
            "astra_score": simulated_score,
            "priority": simulated_priority,
            "cvss_score": cvss_simulated,
            "reasons": assessed.assessment.reasons,
            "confidence": assessed.assessment.confidence,
        },
        "context": {
            "internet_facing": simulated.asset.internet_facing,
            "asset_criticality": simulated.asset.criticality,
            "data_sensitivity": simulated.asset.data_sensitivity,
            "confidentiality": simulated.impact.confidentiality,
            "integrity": simulated.impact.integrity,
            "availability": simulated.impact.availability,
        },
        "errors": [
            getattr(error, "message", str(error))
            for error in errors
        ],
    }


@app.get("/api/decision-lab/acceptance/{finding_id}")
def get_decision_lab_acceptance(finding_id: str):
    _visible(finding_id)
    _ensure_decision_lab_schema()

    from app.persistence.database import get_connection

    with get_connection() as connection:
        row = connection.execute(
            """
            SELECT *
            FROM risk_acceptances
            WHERE finding_id = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (finding_id,),
        ).fetchone()

    if row is None:
        raise HTTPException(
            status_code=404,
            detail="No risk acceptance decision exists.",
        )

    return dict(row)


@app.post("/api/decision-lab/acceptance/{finding_id}")
def save_decision_lab_acceptance(
    finding_id: str,
    request: DecisionLabAcceptanceRequest,
):
    _visible(finding_id)
    _ensure_decision_lab_schema()

    allowed = {"accepted", "deferred", "cleared"}

    decision = request.decision.strip().lower()
    reason = request.reason.strip()

    if decision not in allowed:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "invalid_decision",
                "message": "Decision must be accepted, deferred, or cleared.",
            },
        )

    if not reason:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "reason_required",
                "message": "A reason is required for risk decisions.",
            },
        )

    if request.expiry_date:
        try:
            expiry = date.fromisoformat(request.expiry_date)
        except ValueError:
            expiry = None
        if expiry is None or expiry < datetime.now(timezone.utc).date():
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "invalid_expiry",
                    "message": "Expiry date must be today or later (YYYY-MM-DD).",
                },
            )

    repository = FindingRepository()
    finding = repository.get_canonical(finding_id)

    if finding is None:
        raise HTTPException(
            status_code=404,
            detail=f"Finding '{finding_id}' was not found.",
        )

    acceptance = record_risk_decision(
        finding,
        decision=decision,
        reason=reason,
        expiry_date=request.expiry_date,
    )

    return {
        "status": "saved",
        "acceptance": acceptance,
    }


# ==========================================
# DECISION INTEGRITY
# ==========================================

@app.get("/api/governance/decisions")
def list_risk_decisions():
    """Every active accepted/deferred decision with its integrity status."""
    statuses = [
        status
        for finding in FindingRepository().list_all()
        if (status := decision_status(finding)) is not None
    ]
    statuses.sort(key=lambda status: status["status"] != "stale")
    return {
        "count": len(statuses),
        "stale": sum(status["status"] == "stale" for status in statuses),
        "decisions": statuses,
    }


@app.get("/api/alerts")
def get_alerts(limit: int = 30):
    """Newly exploited CVEs, raised priorities and stale decisions."""
    return list_alerts(limit)


@app.post("/api/governance/decisions/review")
def review_risk_decisions():
    """Flag stale decisions for analyst review (also runs with each refresh)."""
    result = review_decisions(FindingRepository())
    return {key: value for key, value in result.items() if key != "decisions"}


@app.get("/api/decision-lab/history/{finding_id}")
def get_decision_lab_history(finding_id: str):
    _visible(finding_id)
    _ensure_decision_lab_schema()

    from app.persistence.database import get_connection

    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT
                id,
                finding_id,
                event_type,
                previous_score,
                new_score,
                previous_priority,
                new_priority,
                decision,
                reason,
                metadata,
                created_at
            FROM prioritization_history
            WHERE finding_id = ?
            ORDER BY id DESC
            """,
            (finding_id,),
        ).fetchall()

    return {
        "count": len(rows),
        "history": [dict(row) for row in rows],
    }


# ==========================================
# ATTACK PATHS
# ==========================================

class AttackPathRequest(ApiModel):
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
    _visible(finding_id)
    try:
        return FindingRepository().list_attack_paths(finding_id)
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to load attack paths.",
        )


@app.post("/api/attack-paths")
def add_attack_path(request: AttackPathRequest):
    _visible(request.finding_id)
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
    _row_visible("attack_paths", path_id)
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

class RemediationActionRequest(ApiModel):
    finding_id: str
    action_title: str
    action_description: str | None = None
    remediation_type: str | None = None
    owner: str | None = None
    priority: str = "medium"
    notes: str | None = None


class RemediationActionUpdateRequest(ApiModel):
    status: str
    owner: str | None = None
    notes: str | None = None


@app.get("/api/remediation-actions/{finding_id}")
def get_remediation_actions(finding_id: str):
    _visible(finding_id)
    try:
        return FindingRepository().list_remediation_actions(finding_id)
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to load remediation actions.",
        )


@app.post("/api/remediation-actions")
def add_remediation_action(request: RemediationActionRequest):
    _visible(request.finding_id)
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
    _row_visible("remediation_actions", action_id)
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

class SLARequest(ApiModel):
    finding_id: str
    priority: str
    sla_days: int = 7
    due_date: str | None = None


class SLAStatusRequest(ApiModel):
    status: str
    overdue: bool = False


@app.get("/api/sla/{finding_id}")
def get_finding_sla(finding_id: str):
    _visible(finding_id)
    try:
        # No SLA yet is a normal state, not an error: return null.
        return FindingRepository().get_sla(finding_id)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to load SLA.",
        )


@app.post("/api/sla")
def create_or_update_finding_sla(request: SLARequest):
    _visible(request.finding_id)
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
    _visible(finding_id)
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

