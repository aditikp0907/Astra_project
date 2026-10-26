"""
Deleting data: a finding, an uploaded report, a product, or everything.

People must be able to remove what they put into ASTRA and what ASTRA
derived from it. Deletion is complete: a finding's history, correlations,
attack paths, remediation actions, deadlines, risk decisions and version
records go with it, and an uploaded report's stored file is removed.

A finding can come from several uploads (the same issue reported twice is
one finding). Deleting an upload removes the findings that came only from
it; findings another upload also reported are kept and no longer refer to
the deleted upload.

User accounts, sign-in sessions and the public reference data (NVD, EPSS,
KEV, CERT-In, MITRE caches) are not user content and are kept.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from app.auth import workspaces
from app.documents.upload_registry import ensure_upload_schema
from app.persistence.database import get_connection
from app.persistence.history import ensure_history_schema
from app.sdlc.service import ensure_sdlc_schema

UPLOAD_DIR = Path(__file__).resolve().parents[2] / "data" / "uploads"
# Uploaded files are stored as <32 hex characters>.<extension>.
_STORED_FILE = re.compile(r"^[0-9a-f]{32}\.(?:pdf|xml|json|jsonl|csv|nessus)$")

# (table, column) pairs that refer to a finding.
_FINDING_REFERENCES = [
    ("intelligence_provenance", "finding_id"),
    ("finding_correlations", "finding_id"),
    ("finding_correlations", "related_finding_id"),
    ("attack_paths", "finding_id"),
    ("remediation_actions", "finding_id"),
    ("finding_sla", "finding_id"),
    ("risk_acceptances", "finding_id"),
    ("prioritization_history", "finding_id"),
    ("finding_trace", "finding_id"),
    ("version_findings", "finding_id"),
]


def _ensure() -> None:
    ensure_history_schema()
    ensure_upload_schema()
    ensure_sdlc_schema()


def _marks(values: list) -> str:
    return ", ".join("?" for _ in values)


def delete_findings(finding_ids: list[str]) -> int:
    """Delete findings and everything that refers to them. Returns how many findings were deleted."""
    ids = list(dict.fromkeys(i for i in finding_ids if i))
    if not ids:
        return 0
    _ensure()
    deleted = 0
    with get_connection() as connection:
        for start in range(0, len(ids), 500):
            batch = ids[start:start + 500]
            for table, column in _FINDING_REFERENCES:
                # Table and column names come only from the fixed list above.
                connection.execute(
                    f"DELETE FROM {table} WHERE {column} IN ({_marks(batch)})",  # nosec B608
                    batch,
                )
            deleted += connection.execute(
                f"DELETE FROM findings WHERE finding_id IN ({_marks(batch)})",  # nosec B608
                batch,
            ).rowcount
    return deleted


def delete_upload(document_id: str, keep_findings: bool = False) -> dict:
    """
    Delete an uploaded report: its record, its stored file and the findings
    that came only from it (unless keep_findings). Findings also reported by
    another upload are kept.
    """
    _ensure()
    with get_connection() as connection:
        upload = connection.execute(
            "SELECT document_id, filename, organisation FROM report_uploads WHERE document_id = ?", (document_id,)
        ).fetchone()
        rows = connection.execute("SELECT finding_id, raw_fields FROM findings").fetchall()
    if upload is None or not workspaces.allows(upload["organisation"]):
        return {"found": False}

    only_here: list[str] = []
    shared: list[tuple[str, dict]] = []
    for row in rows:
        try:
            raw = json.loads(row["raw_fields"] or "{}")
        except ValueError:
            continue
        documents = [d for d in (raw.get("document_ids") or [raw.get("document_id")]) if d]
        if document_id not in documents:
            continue
        remaining = [d for d in documents if d != document_id]
        if remaining:
            raw["document_ids"] = remaining
            if raw.get("document_id") == document_id:
                raw["document_id"] = remaining[-1]
            shared.append((row["finding_id"], raw))
        else:
            only_here.append(row["finding_id"])

    deleted = 0 if keep_findings else delete_findings(only_here)
    with get_connection() as connection:
        for finding_id, raw in shared:
            connection.execute(
                "UPDATE findings SET raw_fields = ? WHERE finding_id = ?", (json.dumps(raw), finding_id)
            )
        if keep_findings:
            # Kept findings no longer point at a report that does not exist.
            for finding_id in only_here:
                row = connection.execute("SELECT raw_fields FROM findings WHERE finding_id = ?", (finding_id,)).fetchone()
                raw = json.loads(row["raw_fields"] or "{}") if row else {}
                raw.pop("document_ids", None)
                raw.pop("document_id", None)
                connection.execute("UPDATE findings SET raw_fields = ? WHERE finding_id = ?", (json.dumps(raw), finding_id))
        connection.execute("DELETE FROM report_uploads WHERE document_id = ?", (document_id,))
    files = _delete_files(document_id)
    return {
        "found": True,
        "filename": upload["filename"],
        "deleted_findings": deleted,
        "kept_findings": len(shared) + (len(only_here) if keep_findings else 0),
        "deleted_files": files,
    }


def delete_product(product_id: str) -> dict:
    """Delete a product's Software Journey: versions, features and traces. Findings stay."""
    _ensure()
    with get_connection() as connection:
        product = connection.execute("SELECT name, organisation FROM products WHERE product_id = ?", (product_id,)).fetchone()
        if product is None or not workspaces.allows(product["organisation"]):
            return {"found": False}
        versions = [r["version_id"] for r in connection.execute(
            "SELECT version_id FROM product_versions WHERE product_id = ?", (product_id,)
        ).fetchall()]
        if versions:
            connection.execute(
                f"DELETE FROM version_findings WHERE version_id IN ({_marks(versions)})",  # nosec B608
                versions,
            )
        connection.execute("DELETE FROM finding_trace WHERE product_id = ?", (product_id,))
        connection.execute("DELETE FROM product_features WHERE product_id = ?", (product_id,))
        connection.execute("DELETE FROM product_versions WHERE product_id = ?", (product_id,))
        connection.execute("DELETE FROM products WHERE product_id = ?", (product_id,))
    return {"found": True, "name": product["name"], "deleted_versions": len(versions)}


def delete_everything() -> dict:
    """Delete all user content: findings, uploads and their files, products and asset context."""
    _ensure()
    with get_connection() as connection:
        counts = {
            "findings": connection.execute("SELECT COUNT(*) AS n FROM findings").fetchone()["n"],
            "uploads": connection.execute("SELECT COUNT(*) AS n FROM report_uploads").fetchone()["n"],
            "products": connection.execute("SELECT COUNT(*) AS n FROM products").fetchone()["n"],
            "assets": connection.execute("SELECT COUNT(*) AS n FROM assets").fetchone()["n"],
        }
        tables = sorted({table for table, _column in _FINDING_REFERENCES} | {
            "findings", "report_uploads", "products", "product_versions", "product_features", "assets",
        })
        for table in tables:
            # Table names come only from the fixed set above.
            connection.execute(f"DELETE FROM {table}")  # nosec B608
    counts["files"] = _delete_files(None)
    return counts


def _delete_files(document_id: str | None) -> int:
    """Remove stored upload files: one upload's, or all of them. Sample files are kept."""
    if not UPLOAD_DIR.is_dir():
        return 0
    removed = 0
    for path in UPLOAD_DIR.iterdir():
        if not path.is_file() or not _STORED_FILE.match(path.name):
            continue
        if document_id is not None and path.stem != document_id:
            continue
        path.unlink(missing_ok=True)
        removed += 1
    return removed
