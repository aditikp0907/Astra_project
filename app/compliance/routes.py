"""Compliance evidence pack endpoints."""

import base64

from fastapi import APIRouter, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field

from app.auth import workspaces
from app.compliance import evidence
from app.security import audit

router = APIRouter(prefix="/api/compliance")


class EvidenceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    # One organisation; omitted means every workspace the user can see.
    organisation: str | None = Field(default=None, max_length=200)


async def _run(function, *args):
    try:
        return await run_in_threadpool(function, *args)
    except workspaces.WorkspaceDenied:
        raise HTTPException(status_code=404, detail="Organisation not found.") from None
    except evidence.EvidenceError as error:
        raise HTTPException(status_code=400, detail=str(error)) from None


@router.post("/summary")
async def summary(body: EvidenceRequest):
    """What the evidence pack will contain: headline numbers and the framework mapping."""
    data = await _run(evidence.collect, body.organisation)
    return {
        "organisation": data["organisation"],
        "as_of": data["as_of"],
        "summary": data["summary"],
        "frameworks": data["frameworks"],
        "overdue": [f for f in data["findings"] if f["closed_on_time"] == "overdue"][:20],
    }


@router.post("/evidence-pack")
async def evidence_pack(body: EvidenceRequest, request: Request):
    """The evidence pack as a ZIP file (base64, so the signed-in fetch can download it)."""
    user = getattr(request.state, "user", None)
    by = user.get("display_name") if isinstance(user, dict) else None
    filename, content = await _run(evidence.build_pack, body.organisation, by)
    audit(request, "evidence_pack", organisation=body.organisation or "all", bytes=len(content))
    return {"filename": filename, "media_type": "application/zip", "content_base64": base64.b64encode(content).decode("ascii")}
