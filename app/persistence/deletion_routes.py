"""Endpoints for deleting a finding, an uploaded report, a product, or everything."""

import re

from fastapi import APIRouter, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field

from app.auth import workspaces
from app.persistence import deletion
from app.persistence.database import get_connection
from app.security import audit

router = APIRouter(prefix="/api")

_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
CONFIRM_ALL = "DELETE ALL"


class DeleteAllRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    confirm: str = Field(max_length=32)


def _check(value: str) -> str:
    if not _ID.match(value):
        raise HTTPException(status_code=400, detail="Invalid identifier.")
    return value


@router.delete("/findings/{finding_id}")
async def delete_finding(finding_id: str, request: Request):
    _check(finding_id)

    def run():
        with get_connection() as connection:
            row = connection.execute("SELECT title, raw_fields FROM findings WHERE finding_id = ?", (finding_id,)).fetchone()
        if row is None or not workspaces.allows_raw_fields(row["raw_fields"]):
            return None
        deletion.delete_findings([finding_id])
        return row["title"]

    title = await run_in_threadpool(run)
    if title is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    audit(request, "finding_delete", finding_id=finding_id)
    return {"deleted": True, "finding_id": finding_id, "title": title}


@router.delete("/uploads/{document_id}")
async def delete_upload(document_id: str, request: Request, keep_findings: bool = False):
    _check(document_id)
    result = await run_in_threadpool(deletion.delete_upload, document_id, keep_findings)
    if not result["found"]:
        raise HTTPException(status_code=404, detail="Upload not found.")
    audit(
        request,
        "upload_delete",
        document_id=document_id,
        deleted_findings=result["deleted_findings"],
        kept_findings=result["kept_findings"],
    )
    return result


@router.delete("/products/{product_id}")
async def delete_product(product_id: str, request: Request):
    _check(product_id)
    result = await run_in_threadpool(deletion.delete_product, product_id)
    if not result["found"]:
        raise HTTPException(status_code=404, detail="Product not found.")
    audit(request, "product_delete", product_id=product_id)
    return result


@router.post("/data/delete-all")
async def delete_all(body: DeleteAllRequest, request: Request):
    if body.confirm.strip().upper() != CONFIRM_ALL:
        raise HTTPException(status_code=400, detail=f'Type "{CONFIRM_ALL}" to confirm.')
    workspaces.require_unrestricted("delete everything")
    result = await run_in_threadpool(deletion.delete_everything)
    audit(request, "data_delete_all", **result)
    return {"deleted": result}
