"""Remediation plans: specific per-finding plans and the report's crisis plan."""

from datetime import date

from fastapi import APIRouter, HTTPException
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field

from app.persistence.repository import FindingRepository
from app.remediation.playbook import finding_plan, programme
from app.remediation.strategy import decision_plan

router = APIRouter(prefix="/api")


class PlanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    finding_ids: list[str] = Field(max_length=2000)
    report_date: date | None = None


def _load(ids: list[str]):
    repository = FindingRepository()
    findings = [repository.get_canonical(finding_id) for finding_id in dict.fromkeys(ids)]
    return [finding for finding in findings if finding is not None]


@router.post("/remediation/plan")
async def remediation_plan(body: PlanRequest):
    """Plans for the given findings, and the risk treatment / crisis plan for them together."""
    findings = await run_in_threadpool(_load, body.finding_ids)
    today = body.report_date or date.today()
    plans = {finding.finding_id: finding_plan(finding, today) for finding in findings}
    return {
        "plans": plans,
        "programme": programme(findings, today),
        "strategy": decision_plan(findings, plans),
    }


@router.get("/findings/{finding_id}/remediation")
async def finding_remediation(finding_id: str):
    findings = await run_in_threadpool(_load, [finding_id])
    if not findings:
        raise HTTPException(status_code=404, detail="Finding not found.")
    return finding_plan(findings[0])
