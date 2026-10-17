from pathlib import Path
import sqlite3
from typing import Any

from app.domain.errors.models import AstraError, AstraErrorCode


MITRE_DB_PATH = str(Path(__file__).resolve().parents[2] / "data" / "knowledge" / "mitre.db")


class MitreService:
    """Deterministic query service for the local MITRE ATT&CK index."""

    def _get_connection(self) -> sqlite3.Connection:
        try:
            connection = sqlite3.connect(MITRE_DB_PATH)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            return connection

        except sqlite3.Error as exc:
            raise AstraError(
                code=AstraErrorCode.DATABASE_ERROR,
                message="Unable to connect to the MITRE knowledge database.",
                source="mitre",
                details={"operation": "connect"},
                retryable=True,
            ) from exc

    def get_relationships(self, technique_id: str) -> list[dict[str, Any]]:
        """Return ATT&CK relationships connected to a technique."""

        if not isinstance(technique_id, str) or not technique_id.strip():
            raise AstraError(
                code=AstraErrorCode.INVALID_INPUT,
                message="MITRE technique ID is required.",
                source="mitre",
                details={"field": "technique_id"},
            )

        technique_id = technique_id.strip().upper()

        if not technique_id.startswith("T"):
            raise AstraError(
                code=AstraErrorCode.INVALID_INPUT,
                message="MITRE technique ID must start with T.",
                source="mitre",
                details={"technique_id": technique_id},
            )

        connection = self._get_connection()

        try:
            technique = connection.execute(
                """
                SELECT stix_id
                FROM mitre_techniques
                WHERE technique_id = ?
                """,
                (technique_id,),
            ).fetchone()

            if technique is None:
                return []

            stix_id = technique["stix_id"]

            rows = connection.execute(
                """
                SELECT
                    r.relationship_stix_id,
                    r.relationship_type,
                    r.description,
                    r.source_stix_id,
                    r.target_stix_id,
                    source.name AS source_name,
                    source.object_type AS source_type,
                    target.name AS target_name,
                    target.object_type AS target_type
                FROM mitre_relationships r
                LEFT JOIN mitre_objects source
                    ON source.stix_id = r.source_stix_id
                LEFT JOIN mitre_objects target
                    ON target.stix_id = r.target_stix_id
                WHERE r.source_stix_id = ?
                   OR r.target_stix_id = ?
                ORDER BY source.object_type, source.name
                """,
                (stix_id, stix_id),
            ).fetchall()

            return [dict(row) for row in rows]

        except sqlite3.Error as exc:
            raise AstraError(
                code=AstraErrorCode.DATABASE_ERROR,
                message="Unable to query MITRE relationships.",
                source="mitre",
                details={
                    "operation": "get_relationships",
                    "technique_id": technique_id,
                },
                retryable=True,
            ) from exc

        finally:
            connection.close()


    def get_technique(self, technique_id: str) -> dict[str, Any]:
        """Return one ATT&CK technique by external technique ID."""

        if not isinstance(technique_id, str) or not technique_id.strip():
            raise AstraError(
                code=AstraErrorCode.INVALID_INPUT,
                message="MITRE technique ID is required.",
                source="mitre",
                details={"field": "technique_id"},
            )

        technique_id = technique_id.strip().upper()

        if not technique_id.startswith("T"):
            raise AstraError(
                code=AstraErrorCode.INVALID_INPUT,
                message="MITRE technique ID must start with T.",
                source="mitre",
                details={"technique_id": technique_id},
            )

        connection = self._get_connection()

        try:
            row = connection.execute(
                """
                SELECT
                    technique_id,
                    stix_id,
                    name,
                    description,
                    tactic,
                    platforms,
                    is_subtechnique,
                    version,
                    modified,
                    created_at
                FROM mitre_techniques
                WHERE technique_id = ?
                """,
                (technique_id,),
            ).fetchone()

            if row is None:
                return None

            return dict(row)

        except sqlite3.Error as exc:
            raise AstraError(
                code=AstraErrorCode.DATABASE_ERROR,
                message="Unable to query the MITRE technique database.",
                source="mitre",
                details={
                    "operation": "get_technique",
                    "technique_id": technique_id,
                },
                retryable=True,
            ) from exc

        finally:
            connection.close()
