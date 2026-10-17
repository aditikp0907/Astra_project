"""Prioritisation history and risk-acceptance storage."""

import json
from datetime import datetime, timezone

from app.persistence.database import get_connection


def ensure_history_schema() -> None:
    with get_connection() as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS risk_acceptances (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL,
                expiry_date TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_risk_acceptances_finding
                ON risk_acceptances(finding_id);

            CREATE TABLE IF NOT EXISTS prioritization_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                previous_score REAL,
                new_score REAL,
                previous_priority TEXT,
                new_priority TEXT,
                decision TEXT,
                reason TEXT,
                metadata TEXT,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_prioritization_history_finding
                ON prioritization_history(finding_id);
            """
        )


def record_history_event(
    finding_id: str,
    event_type: str,
    previous_score=None,
    new_score=None,
    previous_priority=None,
    new_priority=None,
    decision=None,
    reason=None,
    metadata=None,
) -> None:
    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO prioritization_history (
                finding_id, event_type,
                previous_score, new_score,
                previous_priority, new_priority,
                decision, reason, metadata, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                finding_id,
                event_type,
                previous_score,
                new_score,
                previous_priority,
                new_priority,
                decision,
                reason,
                json.dumps(metadata or {}),
                datetime.now(timezone.utc).isoformat(),
            ),
        )
