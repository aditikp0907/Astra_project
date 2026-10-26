"""
Workspaces: which organisations' data a signed-in user may see.

A workspace is an organisation, the name recorded on every upload and
finding. With sign-in on (ASTRA_AUTH=on), an admin assigns each user the
workspaces they work in:

- admins see every workspace;
- a user with no workspace assigned sees every workspace (so existing
  deployments keep working until an admin restricts someone);
- a user with one or more workspaces sees only those.

The scope is set once per request by the security middleware and read by
the data layer (FindingRepository.get and the other listing functions), so
an endpoint cannot forget to apply it. Background work (the daily refresh,
decision checks) runs outside any request and sees everything.

Without sign-in (one machine, localhost only) there is no scope.
"""

from __future__ import annotations

import json
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone

from app.persistence.database import get_connection

# None: no restriction. A frozenset: the organisation keys this request may see.
_scope: ContextVar[frozenset[str] | None] = ContextVar("astra_workspace_scope", default=None)

MAX_WORKSPACES = 200


class WorkspaceDenied(PermissionError):
    """The current user may not use this organisation's data."""


def key(organisation: str | None) -> str:
    return (organisation or "").strip().lower()


# ============================================================
# Storage
# ============================================================

def ensure_workspace_schema() -> None:
    with get_connection() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS user_workspaces (
                username TEXT NOT NULL,
                organisation_key TEXT NOT NULL,
                organisation TEXT NOT NULL,
                assigned_by TEXT,
                assigned_at TEXT NOT NULL,
                PRIMARY KEY (username, organisation_key)
            )
            """
        )


def workspaces_of(username: str) -> list[str]:
    ensure_workspace_schema()
    with get_connection() as connection:
        rows = connection.execute(
            "SELECT organisation FROM user_workspaces WHERE username = ? ORDER BY organisation",
            (username,),
        ).fetchall()
    return [row["organisation"] for row in rows]


def all_assignments() -> dict[str, list[str]]:
    ensure_workspace_schema()
    with get_connection() as connection:
        rows = connection.execute("SELECT username, organisation FROM user_workspaces ORDER BY organisation").fetchall()
    result: dict[str, list[str]] = {}
    for row in rows:
        result.setdefault(row["username"], []).append(row["organisation"])
    return result


def set_workspaces(username: str, organisations: list[str], assigned_by: str | None = None) -> list[str]:
    """Replace a user's workspaces. An empty list means "every workspace"."""
    cleaned: dict[str, str] = {}
    for organisation in organisations:
        name = " ".join(str(organisation or "").split())[:200]
        if name:
            cleaned.setdefault(key(name), name)
    if len(cleaned) > MAX_WORKSPACES:
        raise ValueError(f"At most {MAX_WORKSPACES} workspaces per user.")
    ensure_workspace_schema()
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with get_connection() as connection:
        connection.execute("DELETE FROM user_workspaces WHERE username = ?", (username,))
        for organisation_key, name in cleaned.items():
            connection.execute(
                "INSERT INTO user_workspaces (username, organisation_key, organisation, assigned_by, assigned_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (username, organisation_key, name, assigned_by, now),
            )
    return sorted(cleaned.values())


def remove_user(username: str) -> None:
    ensure_workspace_schema()
    with get_connection() as connection:
        connection.execute("DELETE FROM user_workspaces WHERE username = ?", (username,))


# ============================================================
# The current request's scope
# ============================================================

def scope_for(user: dict | None) -> frozenset[str] | None:
    """The organisation keys a user may see, or None for everything."""
    if not user or user.get("role") == "admin":
        return None
    names = workspaces_of(user["username"])
    return frozenset(key(name) for name in names) if names else None


def set_scope(scope: frozenset[str] | None):
    return _scope.set(scope)


def reset_scope(token) -> None:
    _scope.reset(token)


@contextmanager
def unscoped():
    """Briefly see every workspace (for checks that must look across them)."""
    token = _scope.set(None)
    try:
        yield
    finally:
        _scope.reset(token)


def current_scope() -> frozenset[str] | None:
    return _scope.get()


def allows(organisation: str | None) -> bool:
    """May the current request see data of this organisation?"""
    scope = _scope.get()
    if scope is None:
        return True
    return key(organisation) in scope


def allows_raw_fields(raw_fields: str | dict | None) -> bool:
    """allows() for a stored finding's raw_fields (JSON text or dict)."""
    if _scope.get() is None:
        return True
    if isinstance(raw_fields, str):
        try:
            raw_fields = json.loads(raw_fields or "{}")
        except ValueError:
            return False
    return allows((raw_fields or {}).get("organisation"))


def require_unrestricted(action: str = "do this") -> None:
    """Some actions span every workspace: only users who can see all of them may do them."""
    if _scope.get() is not None:
        raise WorkspaceDenied(f"Only an admin or a user with access to every workspace can {action}.")


def require(organisation: str | None) -> None:
    """Raise WorkspaceDenied unless the current request may use this organisation."""
    if not allows(organisation):
        raise WorkspaceDenied("Your account does not have access to this organisation's workspace.")
