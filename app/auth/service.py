"""
User accounts and sign-in sessions.

Off by default: on one machine ASTRA is reached only through localhost.
A deployed ASTRA sets ASTRA_AUTH=on, and then every API request except
signing in needs a valid session token (Authorization: Bearer ...).

- Passwords are hashed with scrypt (Python standard library), salted per
  user; the plain password is never stored or logged.
- Session tokens are random 256-bit values. Only their SHA-256 is stored,
  so a copy of the database does not contain usable tokens.
- Roles: admin (everything, including managing users), analyst (all
  ASTRA work), viewer (read-only).
- The first admin comes from ASTRA_ADMIN_USERNAME / ASTRA_ADMIN_PASSWORD,
  set on the server, so nobody can claim a fresh deployment by signing up
  first.
"""

import base64
import hashlib
import hmac
import logging
import os
import re
import secrets
from datetime import datetime, timedelta, timezone

from app.persistence.database import get_connection


log = logging.getLogger("astra.security")

ROLES = ("admin", "analyst", "viewer")
MIN_PASSWORD_LENGTH = 10
USERNAME_PATTERN = re.compile(r"^[a-z0-9._@-]{3,64}$")

# scrypt cost: ~16 MB and ~50 ms per hash, comfortable on a free server.
_SCRYPT = {"n": 2**14, "r": 8, "p": 1}


class AuthError(ValueError):
    """A sign-in or account request that cannot be accepted."""


def auth_enabled() -> bool:
    return os.getenv("ASTRA_AUTH", "off").strip().lower() in {"on", "1", "true", "yes"}


def session_hours() -> float:
    try:
        return max(float(os.getenv("ASTRA_SESSION_HOURS", "12")), 0.25)
    except ValueError:
        return 12.0


# ============================================================
# Schema
# ============================================================

def ensure_auth_schema() -> None:
    with get_connection() as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                display_name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                disabled INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                last_login_at TEXT
            );

            CREATE TABLE IF NOT EXISTS user_sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_user_sessions_user
                ON user_sessions(user_id);
            """
        )


# ============================================================
# Passwords and tokens
# ============================================================

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, dklen=32, **_SCRYPT)
    return "scrypt${n}${r}${p}${salt}${digest}".format(
        **_SCRYPT,
        salt=base64.b64encode(salt).decode(),
        digest=base64.b64encode(digest).decode(),
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(digest)
        actual = hashlib.scrypt(
            password.encode(),
            salt=base64.b64decode(salt),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(expected),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _now() -> datetime:
    return datetime.now(timezone.utc)


# Checked when the username does not exist, so a missing account and a
# wrong password take the same time.
_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


# ============================================================
# Users
# ============================================================

def _public(row) -> dict:
    return {
        "id": row["id"],
        "username": row["username"],
        "display_name": row["display_name"],
        "role": row["role"],
        "disabled": bool(row["disabled"]),
        "created_at": row["created_at"],
        "last_login_at": row["last_login_at"],
    }


def _validate(username: str | None, password: str | None, role: str | None) -> None:
    if username is not None and not USERNAME_PATTERN.fullmatch(username):
        raise AuthError(
            "Usernames are 3-64 characters: lowercase letters, digits, and . _ @ -"
        )
    if password is not None and len(password) < MIN_PASSWORD_LENGTH:
        raise AuthError(f"Passwords need at least {MIN_PASSWORD_LENGTH} characters.")
    if role is not None and role not in ROLES:
        raise AuthError(f"Role must be one of: {', '.join(ROLES)}.")


def create_user(username: str, display_name: str, password: str, role: str) -> dict:
    username = username.strip().lower()
    display_name = " ".join(display_name.split())[:120] or username
    _validate(username, password, role)

    with get_connection() as connection:
        if connection.execute(
            "SELECT 1 FROM users WHERE username = ?", (username,)
        ).fetchone():
            raise AuthError("That username is already taken.")
        connection.execute(
            """
            INSERT INTO users (username, display_name, password_hash, role, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (username, display_name, hash_password(password), role, _now().isoformat()),
        )
        row = connection.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
    return _public(row)


def list_users() -> list[dict]:
    with get_connection() as connection:
        rows = connection.execute("SELECT * FROM users ORDER BY username").fetchall()
    return [_public(row) for row in rows]


def update_user(
    user_id: int,
    *,
    acting_user_id: int,
    display_name: str | None = None,
    role: str | None = None,
    disabled: bool | None = None,
    password: str | None = None,
) -> dict:
    _validate(None, password, role)

    with get_connection() as connection:
        row = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if row is None:
            raise AuthError("No such user.")

        # The last active admin cannot remove their own access.
        losing_admin = row["role"] == "admin" and (
            (role is not None and role != "admin") or disabled is True
        )
        if losing_admin:
            admins = connection.execute(
                "SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND disabled = 0"
            ).fetchone()["n"]
            if admins <= 1:
                raise AuthError("ASTRA needs at least one active admin.")
        if user_id == acting_user_id and disabled is True:
            raise AuthError("You cannot disable your own account.")

        updates: dict = {}
        if display_name is not None and display_name.strip():
            updates["display_name"] = " ".join(display_name.split())[:120]
        if role is not None:
            updates["role"] = role
        if disabled is not None:
            updates["disabled"] = int(disabled)
        if password is not None:
            updates["password_hash"] = hash_password(password)

        if updates:
            # Column names come from the fixed keys above; values are bound.
            assignments = ", ".join(f"{key} = ?" for key in updates)
            connection.execute(
                f"UPDATE users SET {assignments} WHERE id = ?",  # nosec B608
                (*updates.values(), user_id),
            )
        # Disabling or a password reset signs the user out everywhere.
        if disabled or password is not None:
            connection.execute("DELETE FROM user_sessions WHERE user_id = ?", (user_id,))

        row = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return _public(row)


def bootstrap_admin() -> None:
    """Create the first admin from the environment if there is none yet."""
    username = os.getenv("ASTRA_ADMIN_USERNAME", "").strip().lower()
    password = os.getenv("ASTRA_ADMIN_PASSWORD", "")

    with get_connection() as connection:
        has_admin = connection.execute(
            "SELECT 1 FROM users WHERE role = 'admin' AND disabled = 0"
        ).fetchone()
    if has_admin:
        return

    if not username or not password:
        if auth_enabled():
            log.warning(
                "sign-in is on but no admin exists: set ASTRA_ADMIN_USERNAME "
                "and ASTRA_ADMIN_PASSWORD"
            )
        return

    try:
        create_user(username, os.getenv("ASTRA_ADMIN_NAME", username), password, "admin")
        log.info("created the first admin account username=%s", username)
    except AuthError as error:
        log.error("could not create the first admin: %s", error)


# ============================================================
# Sessions
# ============================================================

def sign_in(username: str, password: str) -> tuple[str, dict]:
    username = (username or "").strip().lower()
    with get_connection() as connection:
        row = connection.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

        valid = verify_password(password or "", row["password_hash"] if row else _DUMMY_HASH)
        if row is None or not valid or row["disabled"]:
            raise AuthError("Wrong username or password.")

        token = secrets.token_urlsafe(32)
        now = _now()
        connection.execute(
            "INSERT INTO user_sessions (token_hash, user_id, created_at, expires_at) "
            "VALUES (?, ?, ?, ?)",
            (
                _token_hash(token),
                row["id"],
                now.isoformat(),
                (now + timedelta(hours=session_hours())).isoformat(),
            ),
        )
        connection.execute(
            "UPDATE users SET last_login_at = ? WHERE id = ?", (now.isoformat(), row["id"])
        )
        # Housekeeping: expired sessions are useless.
        connection.execute(
            "DELETE FROM user_sessions WHERE expires_at < ?", (now.isoformat(),)
        )
    return token, _public(row)


def user_for_token(token: str | None) -> dict | None:
    if not token:
        return None
    with get_connection() as connection:
        row = connection.execute(
            """
            SELECT users.*, user_sessions.expires_at AS session_expires_at
            FROM user_sessions
            JOIN users ON users.id = user_sessions.user_id
            WHERE user_sessions.token_hash = ?
            """,
            (_token_hash(token),),
        ).fetchone()
    if row is None or row["disabled"]:
        return None
    if row["session_expires_at"] < _now().isoformat():
        return None
    return _public(row)


def sign_out(token: str | None) -> None:
    if token:
        with get_connection() as connection:
            connection.execute(
                "DELETE FROM user_sessions WHERE token_hash = ?", (_token_hash(token),)
            )


def change_own_password(user_id: int, current: str, new: str) -> None:
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None or not verify_password(current or "", row["password_hash"]):
        raise AuthError("Your current password is not correct.")
    update_user(user_id, acting_user_id=user_id, password=new)


def bearer_token(authorization: str | None) -> str | None:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip() or None
    return None
