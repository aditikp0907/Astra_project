"""Fix Tracker endpoints: work packages, ticket and calendar exports, and the re-test check."""

import re
from datetime import date
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field

from app.remediation import tracker
from app.security import audit

router = APIRouter(prefix="/api/tracker")

_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class ScopeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # One upload's findings; omitted means every finding in ASTRA.
    document_id: str | None = Field(default=None, max_length=64)


class ExportRequest(ScopeRequest):
    format: Literal["csv", "ics"]


class RetestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    original_id: str = Field(max_length=64)
    retest_id: str = Field(max_length=64)


class ApplyRetestRequest(RetestRequest):
    include_not_found: bool = False


def _check(*values: str | None) -> None:
    for value in values:
        if value is not None and not _ID.match(value):
            raise HTTPException(status_code=400, detail="Invalid upload identifier.")


async def _run(function, *args, **kwargs):
    try:
        return await run_in_threadpool(function, *args, **kwargs)
    except tracker.UploadNotFound:
        raise HTTPException(status_code=404, detail="Upload not found.") from None
    except tracker.TrackerError as error:
        raise HTTPException(status_code=400, detail=str(error)) from None


@router.post("/packages")
async def packages(body: ScopeRequest):
    """The plan's actions grouped by owner, with fix progress."""
    _check(body.document_id)
    return await _run(tracker.work_packages, body.document_id)


@router.post("/export")
async def export(body: ExportRequest):
    """Tasks as CSV (Jira, Azure DevOps, ServiceNow) or deadlines as iCalendar."""
    _check(body.document_id)
    plan = await _run(tracker.work_packages, body.document_id)
    stem = f"astra-tasks-{date.today().isoformat()}"
    if body.format == "csv":
        return {"filename": f"{stem}.csv", "media_type": "text/csv", "content": tracker.export_csv(plan)}
    return {"filename": f"{stem}.ics", "media_type": "text/calendar", "content": tracker.export_ics(plan)}


@router.post("/retest")
async def retest(body: RetestRequest):
    """Compare a re-test upload with the original: fixed, still open, not found again, new."""
    _check(body.original_id, body.retest_id)
    return await _run(tracker.compare_retest, body.original_id, body.retest_id)


@router.post("/retest/apply")
async def apply_retest(body: ApplyRetestRequest, request: Request):
    """Close the findings the re-test shows fixed and re-open the ones that came back."""
    _check(body.original_id, body.retest_id)
    user = getattr(request.state, "user", None)
    actor = user.get("display_name") if isinstance(user, dict) else None
    result = await _run(tracker.apply_retest, body.original_id, body.retest_id, body.include_not_found, actor)
    audit(
        request, "retest_applied",
        original=body.original_id, retest=body.retest_id,
        closed=len(result["closed"]), reopened=len(result["reopened"]),
    )
    return result
