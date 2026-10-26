"""
Register of uploaded reports: who brought each report into ASTRA, for which
organisation and engagement, and what came out of it.

ASTRA has no user accounts (see app/security.py), so "uploaded by" is the
name the person entered. The audit log also records the client address and
request ID of every upload, which is the evidence that does not depend on
what was typed. A SHA-256 of the file shows when the same report is
uploaded again, by whom and when it was first seen.
"""

from datetime import datetime, timezone

from app.auth import workspaces
from app.persistence.database import get_connection


TEXT_LIMITS = {
    "organisation": 120,
    "engagement": 160,
    "uploaded_by": 120,
    "assessor": 120,
    "notes": 1000,
}


def ensure_upload_schema() -> None:
    with get_connection() as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS report_uploads (
                document_id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                organisation TEXT,
                engagement TEXT,
                uploaded_by TEXT,
                assessor TEXT,
                test_date TEXT,
                notes TEXT,
                uploaded_at TEXT NOT NULL,
                client TEXT,
                page_count INTEGER,
                ocr_pages INTEGER,
                extraction_method TEXT,
                findings_found INTEGER,
                findings_new INTEGER,
                findings_updated INTEGER,
                status TEXT NOT NULL DEFAULT 'processing'
            );

            CREATE INDEX IF NOT EXISTS idx_uploads_organisation
                ON report_uploads(organisation);

            CREATE INDEX IF NOT EXISTS idx_uploads_sha256
                ON report_uploads(sha256);
            """
        )


def clean_metadata(raw: dict) -> dict:
    """Trim, length-limit and blank-to-None the analyst-entered fields."""
    cleaned = {}
    for field, limit in TEXT_LIMITS.items():
        value = (raw.get(field) or "").strip()
        cleaned[field] = " ".join(value.split())[:limit] or None
    test_date = (raw.get("test_date") or "").strip()
    try:
        cleaned["test_date"] = (
            datetime.strptime(test_date, "%Y-%m-%d").date().isoformat()
            if test_date
            else None
        )
    except ValueError:
        cleaned["test_date"] = None
    return cleaned


def previous_uploads(sha256: str) -> list[dict]:
    """Earlier uploads of the identical file, oldest first."""
    ensure_upload_schema()
    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT document_id, filename, organisation, engagement,
                   uploaded_by, uploaded_at
            FROM report_uploads
            WHERE sha256 = ? AND status = 'completed'
            ORDER BY uploaded_at
            """,
            (sha256,),
        ).fetchall()
    # Another workspace's upload of the same file is not shown.
    return [dict(row) for row in rows if workspaces.allows(row["organisation"])]


def record_upload(
    *,
    document_id: str,
    filename: str,
    sha256: str,
    size_bytes: int,
    metadata: dict,
    client: str,
) -> str:
    """Register an upload as it starts; returns the upload time."""
    ensure_upload_schema()
    uploaded_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO report_uploads (
                document_id, filename, sha256, size_bytes, organisation,
                engagement, uploaded_by, assessor, test_date, notes,
                uploaded_at, client
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                document_id,
                filename,
                sha256,
                size_bytes,
                metadata.get("organisation"),
                metadata.get("engagement"),
                metadata.get("uploaded_by"),
                metadata.get("assessor"),
                metadata.get("test_date"),
                metadata.get("notes"),
                uploaded_at,
                client,
            ),
        )
    return uploaded_at


def complete_upload(document_id: str, **results) -> None:
    """Record what the upload produced (or that it failed)."""
    allowed = {
        "page_count",
        "ocr_pages",
        "extraction_method",
        "findings_found",
        "findings_new",
        "findings_updated",
        "status",
    }
    fields = {key: value for key, value in results.items() if key in allowed}
    if not fields:
        return
    # Column names come only from the fixed `allowed` set; every value is
    # a bound parameter.
    assignments = ", ".join(f"{key} = ?" for key in fields)
    with get_connection() as connection:
        connection.execute(
            f"UPDATE report_uploads SET {assignments} WHERE document_id = ?",  # nosec B608
            (*fields.values(), document_id),
        )


def list_uploads(organisation: str | None = None, limit: int = 200) -> list[dict]:
    ensure_upload_schema()
    query = "SELECT * FROM report_uploads"
    conditions: list[str] = []
    params: list = []
    if organisation:
        conditions.append("LOWER(organisation) = LOWER(?)")
        params.append(organisation)
    scope = workspaces.current_scope()
    if scope is not None:
        # Only the signed-in user's workspaces (an empty scope matches nothing).
        keys = sorted(scope) or [""]
        conditions.append("LOWER(TRIM(COALESCE(organisation, ''))) IN (" + ", ".join("?" for _ in keys) + ")")
        params.extend(keys)
    if conditions:
        query += " WHERE " + " AND ".join(conditions)
    query += " ORDER BY uploaded_at DESC LIMIT ?"
    params.append(max(1, min(limit, 1000)))
    with get_connection() as connection:
        rows = connection.execute(query, params).fetchall()
    # The client address is kept for the audit trail, not shown in the UI.
    return [{key: row[key] for key in row.keys() if key != "client"} for row in rows]


def organisations() -> list[dict]:
    """Each organisation with its number of uploads and last upload."""
    ensure_upload_schema()
    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT MIN(organisation) AS organisation,
                   COUNT(*) AS uploads,
                   SUM(COALESCE(findings_found, 0)) AS findings,
                   MAX(uploaded_at) AS last_upload
            FROM report_uploads
            WHERE organisation IS NOT NULL AND status = 'completed'
            GROUP BY LOWER(organisation)
            ORDER BY last_upload DESC
            """
        ).fetchall()
    return [dict(row) for row in rows if workspaces.allows(row["organisation"])]
