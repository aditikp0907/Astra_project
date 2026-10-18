"""Sign-in, sign-out and user management endpoints."""

from fastapi import APIRouter, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field

from app.auth import service
from app.security import audit


router = APIRouter(prefix="/api")


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginRequest(_Body):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


class PasswordRequest(_Body):
    current_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


class NewUserRequest(_Body):
    username: str = Field(max_length=64)
    display_name: str = Field(max_length=120)
    password: str = Field(max_length=256)
    role: str = Field(max_length=16)


class UpdateUserRequest(_Body):
    display_name: str | None = Field(default=None, max_length=120)
    role: str | None = Field(default=None, max_length=16)
    disabled: bool | None = None
    password: str | None = Field(default=None, max_length=256)


def _bad_request(error: service.AuthError) -> HTTPException:
    return HTTPException(status_code=400, detail=str(error))


def _current_user(request: Request) -> dict:
    user = getattr(request.state, "user", None)
    if user is None:
        raise HTTPException(status_code=401, detail="Sign in to continue.")
    return user


def _require_admin(request: Request) -> dict:
    user = _current_user(request)
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Only an admin can manage users.")
    return user


@router.get("/auth/config")
def auth_config():
    """Public: tells the interface whether to show the sign-in page."""
    return {"auth_enabled": service.auth_enabled()}


@router.post("/auth/login")
async def login(request: Request, body: LoginRequest):
    try:
        token, user = await run_in_threadpool(service.sign_in, body.username, body.password)
    except service.AuthError as error:
        audit(request, "sign_in_failed", username=body.username.lower())
        raise HTTPException(status_code=401, detail=str(error)) from error
    audit(request, "sign_in", username=user["username"])
    return {
        "token": token,
        "expires_in_hours": service.session_hours(),
        "user": user,
    }


@router.post("/auth/logout")
def logout(request: Request):
    service.sign_out(service.bearer_token(request.headers.get("authorization")))
    return {"signed_out": True}


@router.get("/auth/me")
def me(request: Request):
    if not service.auth_enabled():
        return {"auth_enabled": False, "user": None}
    return {"auth_enabled": True, "user": _current_user(request)}


@router.post("/auth/password")
def change_password(request: Request, body: PasswordRequest):
    user = _current_user(request)
    try:
        service.change_own_password(user["id"], body.current_password, body.new_password)
    except service.AuthError as error:
        raise _bad_request(error) from error
    audit(request, "password_changed", username=user["username"])
    return {"changed": True, "signed_out": True}


@router.get("/users")
def get_users(request: Request):
    _require_admin(request)
    return {"users": service.list_users(), "roles": list(service.ROLES)}


@router.post("/users")
def add_user(request: Request, body: NewUserRequest):
    admin = _require_admin(request)
    try:
        user = service.create_user(body.username, body.display_name, body.password, body.role)
    except service.AuthError as error:
        raise _bad_request(error) from error
    audit(request, "user_created", by=admin["username"], username=user["username"], role=user["role"])
    return {"user": user}


@router.patch("/users/{user_id}")
def edit_user(request: Request, user_id: int, body: UpdateUserRequest):
    admin = _require_admin(request)
    try:
        user = service.update_user(
            user_id,
            acting_user_id=admin["id"],
            display_name=body.display_name,
            role=body.role,
            disabled=body.disabled,
            password=body.password,
        )
    except service.AuthError as error:
        raise _bad_request(error) from error
    audit(
        request,
        "user_updated",
        by=admin["username"],
        username=user["username"],
        role=body.role,
        disabled=body.disabled,
        password_reset=body.password is not None,
    )
    return {"user": user}
