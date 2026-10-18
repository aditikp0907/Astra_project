"""Software journey endpoints: products, versions, features and finding traces."""

from fastapi import APIRouter, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field

from app.sdlc import service
from app.security import audit

router = APIRouter(prefix="/api")


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ProductRequest(_Body):
    name: str = Field(max_length=120)
    organisation: str | None = Field(default=None, max_length=120)
    description: str | None = Field(default=None, max_length=600)


class VersionRequest(_Body):
    version: str = Field(max_length=40)
    build: str | None = Field(default=None, max_length=60)
    stage: str | None = Field(default=None, max_length=20)
    status: str | None = Field(default=None, max_length=20)
    released_at: str | None = Field(default=None, max_length=40)
    notes: str | None = Field(default=None, max_length=1000)


class VersionUpdate(_Body):
    build: str | None = Field(default=None, max_length=60)
    stage: str | None = Field(default=None, max_length=20)
    status: str | None = Field(default=None, max_length=20)
    released_at: str | None = Field(default=None, max_length=40)
    notes: str | None = Field(default=None, max_length=1000)


class FeatureRequest(_Body):
    name: str = Field(max_length=120)
    segment: str | None = Field(default=None, max_length=80)
    introduced_version_id: str | None = Field(default=None, max_length=64)
    notes: str | None = Field(default=None, max_length=1000)


class FeatureUpdate(_Body):
    name: str | None = Field(default=None, max_length=120)
    segment: str | None = Field(default=None, max_length=80)
    introduced_version_id: str | None = Field(default=None, max_length=64)
    notes: str | None = Field(default=None, max_length=1000)


class TraceRequest(_Body):
    product_id: str = Field(max_length=64)
    feature_id: str | None = Field(default=None, max_length=64)
    introduced_version_id: str | None = Field(default=None, max_length=64)
    found_version_id: str | None = Field(default=None, max_length=64)
    found_stage: str | None = Field(default=None, max_length=20)
    fixed_version_id: str | None = Field(default=None, max_length=64)
    fix_confirmed: bool | None = None
    reopened: bool | None = None
    cause: str | None = Field(default=None, max_length=1000)


class PresenceRequest(_Body):
    finding_id: str = Field(max_length=64)
    state: str = Field(max_length=10)


def _call(function, *args, **kwargs):
    try:
        return function(*args, **kwargs)
    except service.SdlcNotFound as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except service.SdlcError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


def _who(request: Request) -> str | None:
    user = getattr(request.state, "user", None)
    return user["display_name"] if user else None


@router.get("/products")
async def list_products():
    return {"products": await run_in_threadpool(_call, service.list_products), "stages": service.SDLC_STAGES}


@router.post("/products")
async def create_product(body: ProductRequest, request: Request):
    product = await run_in_threadpool(_call, service.create_product, body.name, body.organisation, body.description)
    audit(request, "product_create", product_id=product["product_id"], name=product["name"])
    return product


@router.get("/products/{product_id}/journey")
async def product_journey(product_id: str):
    return await run_in_threadpool(_call, service.journey, product_id)


@router.post("/products/{product_id}/versions")
async def add_version(product_id: str, body: VersionRequest, request: Request):
    version = await run_in_threadpool(_call, service.add_version, product_id, **body.model_dump())
    audit(request, "version_add", product_id=product_id, version=version["version"], build=version["build"])
    return version


@router.patch("/versions/{version_id}")
async def update_version(version_id: str, body: VersionUpdate, request: Request):
    version = await run_in_threadpool(_call, service.update_version, version_id, **body.model_dump(exclude_unset=True))
    audit(request, "version_update", version_id=version_id)
    return version


@router.post("/versions/{version_id}/findings")
async def set_presence(version_id: str, body: PresenceRequest, request: Request):
    result = await run_in_threadpool(_call, service.set_presence, version_id, body.finding_id, body.state)
    audit(request, "version_presence", version_id=version_id, finding_id=body.finding_id, state=body.state)
    return result


@router.post("/products/{product_id}/features")
async def add_feature(product_id: str, body: FeatureRequest, request: Request):
    feature = await run_in_threadpool(_call, service.add_feature, product_id, **body.model_dump())
    audit(request, "feature_add", product_id=product_id, feature=feature["name"])
    return feature


@router.patch("/features/{feature_id}")
async def update_feature(feature_id: str, body: FeatureUpdate, request: Request):
    feature = await run_in_threadpool(_call, service.update_feature, feature_id, **body.model_dump(exclude_unset=True))
    audit(request, "feature_update", feature_id=feature_id)
    return feature


@router.get("/findings/{finding_id}/trace")
async def get_trace(finding_id: str):
    return {"trace": await run_in_threadpool(_call, service.get_trace, finding_id)}


@router.put("/findings/{finding_id}/trace")
async def set_trace(finding_id: str, body: TraceRequest, request: Request):
    fields = body.model_dump(exclude_unset=True)
    product_id = fields.pop("product_id")
    trace = await run_in_threadpool(_call, service.set_trace, finding_id, product_id, _who(request), **fields)
    audit(request, "finding_trace", finding_id=finding_id, product_id=product_id, fields=sorted(fields))
    return {"trace": trace}
