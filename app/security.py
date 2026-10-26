"""
HTTP security controls for the ASTRA API.

Threat model: ASTRA runs as a single-user service bound to localhost and is
used from the ASTRA web UI. The main web risks are other websites in the
same browser sending requests to the local API (CSRF), oversized or
malicious uploads, and leaking internal details in error responses.

Controls (OWASP Top 10 references in brackets):

- Origin verification for state-changing requests [A01]: browser requests
  with an Origin outside ASTRA_ALLOWED_ORIGINS are rejected. Browsers always
  send Origin on cross-origin POST/PATCH/DELETE, including plain HTML form
  posts that bypass CORS preflight.
- Request size limit [A04]: bodies over MAX_REQUEST_BYTES are rejected.
- Rate limiting [A04]: per client and route group, in memory.
- Security headers [A05] on every response.
- Generic error responses [A05]: unhandled exceptions are logged with a
  request ID; clients receive only the ID.
- Security and audit logging [A09] to logs/astra.log.

Sign-in [A01/A07]: with ASTRA_AUTH=on (required when ASTRA is reachable
beyond localhost) every API request except signing in needs a valid
session token; viewers are read-only. See app/auth/service.py.
"""

import logging
import os
import re
import time
import uuid
from collections import defaultdict, deque
from logging.handlers import RotatingFileHandler
from pathlib import Path

from fastapi import HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

LOG_DIR = Path(__file__).resolve().parents[1] / "logs"

DEFAULT_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173"
ALLOWED_ORIGINS = [
    origin.strip().rstrip("/")
    for origin in os.getenv("ASTRA_ALLOWED_ORIGINS", DEFAULT_ORIGINS).split(",")
    if origin.strip()
]

MAX_REQUEST_BYTES = 30 * 1024 * 1024      # uploads are capped at 25 MB
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

# (requests, window seconds) per client and group.
RATE_LIMITS = {
    "upload": (10, 60),
    "write": (120, 60),
    # Slows down password guessing [A07].
    "auth": (10, 60),
}

# Reachable without signing in when sign-in is on (ASTRA_AUTH=on).
PUBLIC_PATHS = {"/api/auth/login", "/api/auth/config", "/api/health"}
# The only changes a read-only viewer may make: to their own session.
VIEWER_WRITE_PATHS = {"/api/auth/logout", "/api/auth/password"}

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-site",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    # The API only returns JSON; nothing should execute from it.
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Cache-Control": "no-store",
}

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,7}$")


# ============================================================
# Logging
# ============================================================

def configure_logging() -> None:
    logger = logging.getLogger("astra")
    if logger.handlers:
        return

    LOG_DIR.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(
        LOG_DIR / "astra.log",
        maxBytes=5 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    )
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


security_log = logging.getLogger("astra.security")
audit_log = logging.getLogger("astra.audit")
error_log = logging.getLogger("astra.error")


def client_id(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def audit(request: Request, action: str, **fields) -> None:
    """Record a state-changing action. Never pass secrets or file contents."""
    details = " ".join(f"{key}={value!r}" for key, value in fields.items())
    audit_log.info(
        "action=%s client=%s request_id=%s %s",
        action,
        client_id(request),
        getattr(request.state, "request_id", "-"),
        details,
    )


# ============================================================
# Middleware
# ============================================================

class _RateLimiter:
    def __init__(self) -> None:
        self._hits: dict[tuple[str, str], deque] = defaultdict(deque)

    def allow(self, key: str, group: str) -> bool:
        limit, window = RATE_LIMITS[group]
        now = time.monotonic()
        hits = self._hits[(key, group)]

        while hits and now - hits[0] > window:
            hits.popleft()

        if len(hits) >= limit:
            return False

        hits.append(now)
        return True


_rate_limiter = _RateLimiter()


def _rate_group(request: Request) -> str | None:
    if request.method not in UNSAFE_METHODS:
        return None
    if request.url.path == "/api/auth/login":
        return "auth"
    if request.url.path.startswith(("/api/documents/upload", "/api/audit/")):
        return "upload"
    return "write"


def _error(status: int, code: str, message: str, request_id: str) -> JSONResponse:
    response = JSONResponse(
        status_code=status,
        content={
            "detail": {
                "code": code,
                "message": message,
                "request_id": request_id,
            }
        },
    )
    return response


class SecurityMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        request_id = uuid.uuid4().hex[:16]
        request.state.request_id = request_id

        response = await self._check(request, request_id)
        if response is None:
            # The signed-in user's workspaces limit what the data layer returns.
            from app.auth import workspaces

            user = getattr(request.state, "user", None)
            scope = await run_in_threadpool(workspaces.scope_for, user) if user else None
            scope_token = workspaces.set_scope(scope)
            try:
                response = await call_next(request)
            except Exception:
                error_log.exception(
                    "unhandled error request_id=%s %s %s",
                    request_id,
                    request.method,
                    request.url.path,
                )
                response = _error(
                    500,
                    "internal_error",
                    "An internal error occurred. Quote the request ID when "
                    "reporting it.",
                    request_id,
                )
            finally:
                workspaces.reset_scope(scope_token)

        for header, value in SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        response.headers["X-Request-ID"] = request_id

        # Audit trail of every state-changing request [A09].
        if request.method in UNSAFE_METHODS:
            audit_log.info(
                "request method=%s path=%s status=%s client=%s request_id=%s",
                request.method,
                request.url.path,
                response.status_code,
                client_id(request),
                request_id,
            )

        return response

    async def _check(self, request: Request, request_id: str):
        if request.method in UNSAFE_METHODS:
            origin = request.headers.get("origin")
            fetch_site = request.headers.get("sec-fetch-site")

            if origin and origin.rstrip("/") not in ALLOWED_ORIGINS:
                security_log.warning(
                    "blocked cross-origin request origin=%r path=%s client=%s",
                    origin,
                    request.url.path,
                    client_id(request),
                )
                return _error(
                    403,
                    "origin_not_allowed",
                    "Requests from this origin are not allowed.",
                    request_id,
                )

            if not origin and fetch_site == "cross-site":
                security_log.warning(
                    "blocked cross-site request without origin path=%s",
                    request.url.path,
                )
                return _error(
                    403,
                    "origin_not_allowed",
                    "Cross-site requests are not allowed.",
                    request_id,
                )

        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > MAX_REQUEST_BYTES:
            security_log.warning(
                "rejected oversized request bytes=%s path=%s",
                length,
                request.url.path,
            )
            return _error(
                413, "payload_too_large", "The request is too large.", request_id
            )

        group = _rate_group(request)
        if group and not _rate_limiter.allow(client_id(request), group):
            security_log.warning(
                "rate limit exceeded group=%s client=%s path=%s",
                group,
                client_id(request),
                request.url.path,
            )
            return _error(
                429,
                "rate_limited",
                "Too many requests. Please wait a moment and try again.",
                request_id,
            )

        return await self._authenticate(request, request_id)

    async def _authenticate(self, request: Request, request_id: str):
        """Sign-in gate [A01/A07]; a no-op unless ASTRA_AUTH=on."""
        from app.auth import service as auth

        path = request.url.path
        if not auth.auth_enabled() or not path.startswith("/api/") or path in PUBLIC_PATHS:
            return None

        token = auth.bearer_token(request.headers.get("authorization"))
        user = await run_in_threadpool(auth.user_for_token, token)
        if user is None:
            return _error(401, "not_signed_in", "Sign in to continue.", request_id)

        if (
            user["role"] == "viewer"
            and request.method in UNSAFE_METHODS
            and path not in VIEWER_WRITE_PATHS
        ):
            security_log.warning(
                "viewer write blocked user=%s path=%s", user["username"], path
            )
            return _error(
                403,
                "read_only",
                "Your account can view ASTRA but not change it.",
                request_id,
            )

        request.state.user = user
        return None


# ============================================================
# Validation helpers
# ============================================================

def validate_cve_id(cve_id: str) -> str:
    normalized = cve_id.strip().upper()
    if not CVE_PATTERN.fullmatch(normalized):
        raise HTTPException(
            status_code=422,
            detail={
                "code": "invalid_cve_id",
                "message": "CVE ID must look like CVE-2024-12345.",
            },
        )
    return normalized


def safe_display_name(filename: str, limit: int = 200) -> str:
    """A filename for display and records only; never used as a path."""
    name = Path(filename.replace("\\", "/")).name
    name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip()
    return name[:limit] or "upload.pdf"
