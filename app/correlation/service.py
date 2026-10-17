import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from app.persistence.database import get_connection


LOG_DIR = Path(__file__).resolve().parents[2] / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)

CORRELATION_LOG = LOG_DIR / "correlation.log"


def _log(message: str) -> None:
    timestamp = datetime.now(timezone.utc).isoformat()
    with CORRELATION_LOG.open("a", encoding="utf-8") as handle:
        handle.write(f"{timestamp} | {message}\n")


def _normalize(value: str | None) -> str:
    if not value:
        return ""

    value = value.upper().strip()
    value = re.sub(r"[^A-Z0-9]+", " ", value)
    return " ".join(value.split())


def _correlation_score(a, b) -> tuple[float, list[str]]:
    score = 0.0
    reasons = []

    # Strongest signal: same CVE.
    if a["cve_id"] and b["cve_id"]:
        if a["cve_id"].upper() == b["cve_id"].upper():
            score += 0.60
            reasons.append("same_cve")

    # Same CWE is useful but not enough by itself.
    if a["cwe_id"] and b["cwe_id"]:
        if a["cwe_id"].upper() == b["cwe_id"].upper():
            score += 0.15
            reasons.append("same_cwe")

    # Same asset is an important environmental signal.
    if a["asset_ip"] and b["asset_ip"]:
        if a["asset_ip"] == b["asset_ip"]:
            score += 0.15
            reasons.append("same_asset_ip")

    # Normalized vulnerability title.
    title_a = _normalize(a["title"])
    title_b = _normalize(b["title"])

    if title_a and title_b and title_a == title_b:
        score += 0.10
        reasons.append("same_normalized_title")

    return min(score, 1.0), reasons


def find_correlations(
    threshold: float = 0.75,
) -> list[dict]:
    """
    Compare persisted findings and return probable correlations.

    No findings are deleted or merged automatically.
    Correlations above the threshold require analyst confirmation.
    """

    try:
        connection = get_connection()

        rows = connection.execute(
            """
            SELECT
                finding_id,
                title,
                cve_id,
                cwe_id,
                asset_ip
            FROM findings
            ORDER BY finding_id
            """
        ).fetchall()

        correlations = []

        for index, first in enumerate(rows):
            for second in rows[index + 1:]:
                score, reasons = _correlation_score(first, second)

                if score >= threshold:
                    correlations.append(
                        {
                            "finding_id": first["finding_id"],
                            "related_finding_id": second["finding_id"],
                            "correlation_score": round(score, 3),
                            "correlation_type": ",".join(reasons),
                            "review_required": True,
                        }
                    )

        connection.close()

        _log(
            f"Correlation scan completed: "
            f"{len(rows)} findings, "
            f"{len(correlations)} candidate correlations"
        )

        return correlations

    except sqlite3.Error as error:
        _log(f"Database correlation error: {error}")
        return []

    except Exception as error:
        _log(f"Unexpected correlation error: {error}")
        return []


def persist_correlations(correlations: list[dict]) -> int:
    """
    Persist candidate correlations safely.

    Existing records are preserved.
    No automatic merging/deletion occurs.
    """

    if not correlations:
        return 0

    try:
        connection = get_connection()

        now = datetime.now(timezone.utc).isoformat()
        written = 0

        for item in correlations:
            connection.execute(
                """
                INSERT OR IGNORE INTO finding_correlations (
                    finding_id,
                    related_finding_id,
                    correlation_score,
                    correlation_type,
                    review_required,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    item["finding_id"],
                    item["related_finding_id"],
                    item["correlation_score"],
                    item["correlation_type"],
                    1,
                    now,
                ),
            )

            if connection.total_changes:
                written += 1

        connection.commit()
        connection.close()

        _log(f"Persisted {written} correlation candidates.")

        return written

    except sqlite3.Error as error:
        _log(f"Correlation persistence error: {error}")
        return 0

    except Exception as error:
        _log(f"Unexpected persistence error: {error}")
        return 0


def run_correlation(threshold: float = 0.75) -> dict:
    """
    Self-healing correlation operation.

    If correlation fails, ASTRA returns a safe result instead
    of crashing the complete assessment service.
    """

    try:
        correlations = find_correlations(threshold)
        persisted = persist_correlations(correlations)

        return {
            "status": "completed",
            "candidate_count": len(correlations),
            "persisted_count": persisted,
            "threshold": threshold,
            "requires_review": bool(correlations),
        }

    except Exception as error:
        _log(f"Correlation recovery fallback: {error}")

        return {
            "status": "degraded",
            "candidate_count": 0,
            "persisted_count": 0,
            "threshold": threshold,
            "requires_review": True,
            "error": "Correlation temporarily unavailable. Existing findings were preserved.",
        }


