import re
import json

from app.auth import workspaces
from app.domain.models.canonical_finding import (
    AssetContext,
    AssessmentContext,
    AnalystReview,
    CanonicalFinding,
    ImpactContext,
    ThreatContext,
    VulnerabilityContext,
)
from app.domain.models.enums import (
    AnalystDecision,
    AstraPriority,
    FindingStatus,
    ReviewStatus,
)
from app.domain.models.provenance import IntelligenceProvenance
from app.persistence.database import get_connection


class FindingRepository:

    def save(self, finding: CanonicalFinding) -> None:
        values = _finding_row(finding)
        columns = list(values)
        updates = ", ".join(
            f"{column} = excluded.{column}"
            for column in columns
            if column not in ("finding_id", "created_at")
        )

        with get_connection() as connection:
            # An upsert, not INSERT OR REPLACE: REPLACE deletes the row
            # first, and the ON DELETE CASCADE foreign keys would then wipe
            # the finding's remediation actions, SLA, attack paths and
            # correlations on every re-score.
            # Column names are the fixed keys of _finding_row(); every value
            # is a bound parameter.
            query = (
                f"INSERT INTO findings ({', '.join(columns)}) "  # nosec B608
                f"VALUES ({', '.join(':' + column for column in columns)}) "
                f"ON CONFLICT(finding_id) DO UPDATE SET {updates}"
            )
            connection.execute(query, values)

            connection.execute(
                "DELETE FROM intelligence_provenance WHERE finding_id = ?",
                (finding.finding_id,),
            )

            for provenance in finding.intelligence_provenance:
                connection.execute(
                    """
                    INSERT INTO intelligence_provenance (
                        finding_id,
                        source,
                        source_record_id,
                        source_url,
                        source_version,
                        retrieved_at,
                        status,
                        fields,
                        metadata
                    )
                    VALUES (
                        :finding_id,
                        :source,
                        :source_record_id,
                        :source_url,
                        :source_version,
                        :retrieved_at,
                        :status,
                        :fields,
                        :metadata
                    )
                    """,
                    {
                        "finding_id": finding.finding_id,
                        "source": provenance.source,
                        "source_record_id": provenance.source_record_id,
                        "source_url": provenance.source_url,
                        "source_version": provenance.source_version,
                        "retrieved_at": provenance.retrieved_at.isoformat(),
                        "status": provenance.status,
                        "fields": json.dumps(provenance.fields),
                        "metadata": json.dumps(provenance.metadata),
                    },
                )

    def set_mitre_mapping(
        self,
        finding_id: str,
        technique_id: str,
        rationale: str | None = None,
        confidence: int = 100,
        source_url: str | None = None,
        source_version: str | None = None,
    ) -> CanonicalFinding | None:
        from datetime import datetime, timezone

        if not isinstance(finding_id, str) or not finding_id.strip():
            raise ValueError("finding_id is required.")

        if not isinstance(technique_id, str) or not technique_id.strip():
            raise ValueError("technique_id is required.")

        normalized_finding_id = finding_id.strip()
        normalized_technique_id = technique_id.strip().upper()

        if not re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", normalized_technique_id):
            raise ValueError("Invalid MITRE ATT&CK technique ID format.")

        if not isinstance(confidence, int) or not 0 <= confidence <= 100:
            raise ValueError("confidence must be between 0 and 100.")

        now = datetime.now(timezone.utc).isoformat()

        metadata = {
            "mapping_type": "analyst_verified",
            "rationale": rationale.strip() if isinstance(rationale, str) and rationale.strip() else None,
            "confidence": confidence,
        }

        with get_connection() as connection:
            cursor = connection.execute(
                """
                UPDATE findings
                SET
                    attack_technique = ?,
                    updated_at = ?
                WHERE finding_id = ?
                """,
                (
                    normalized_technique_id,
                    now,
                    normalized_finding_id,
                ),
            )

            if cursor.rowcount == 0:
                return None

            connection.execute(
                """
                INSERT INTO intelligence_provenance (
                    finding_id,
                    source,
                    source_record_id,
                    source_url,
                    source_version,
                    retrieved_at,
                    status,
                    fields,
                    metadata
                )
                VALUES (
                    :finding_id,
                    :source,
                    :source_record_id,
                    :source_url,
                    :source_version,
                    :retrieved_at,
                    :status,
                    :fields,
                    :metadata
                )
                """,
                {
                    "finding_id": normalized_finding_id,
                    "source": "MITRE ATT&CK",
                    "source_record_id": normalized_technique_id,
                    "source_url": source_url,
                    "source_version": source_version,
                    "retrieved_at": now,
                    "status": "verified",
                    "fields": json.dumps(["attack_technique"]),
                    "metadata": json.dumps(metadata),
                },
            )

        return self.get_canonical(normalized_finding_id)

    def update_review(
        self,
        finding_id: str,
        decision: AnalystDecision,
        notes: str | None = None,
        priority: AstraPriority | None = None,
    ) -> CanonicalFinding | None:
        """
        Record the analyst's review of ASTRA's assessment.

        accept  - the analyst agrees with ASTRA's priority
        modify  - the analyst sets their own priority (stored beside ASTRA's)
        reject  - the finding is not a real vulnerability: it is closed as a
                  false positive. Accepting or modifying reopens it.
        """
        from datetime import datetime, timezone

        finding = self.get_canonical(finding_id)
        if finding is None:
            return None

        now = datetime.now(timezone.utc)
        finding.analyst_review.status = ReviewStatus.REVIEWED
        finding.analyst_review.decision = decision
        finding.analyst_review.priority = (
            priority if decision == AnalystDecision.MODIFY else None
        )
        finding.analyst_review.notes = notes
        finding.analyst_review.reviewed_at = now
        finding.requires_review = False

        if decision == AnalystDecision.REJECT:
            finding.status = FindingStatus.FALSE_POSITIVE
            finding.status_updated_at = now
        elif finding.status == FindingStatus.FALSE_POSITIVE:
            finding.status = FindingStatus.OPEN
            finding.status_updated_at = now

        finding.updated_at = now
        self.save(finding)
        return self.get_canonical(finding_id)

    def set_status(
        self,
        finding_id: str,
        status: FindingStatus,
    ) -> CanonicalFinding | None:
        """Move a finding through its lifecycle."""
        from datetime import datetime, timezone

        finding = self.get_canonical(finding_id)
        if finding is None:
            return None

        now = datetime.now(timezone.utc)
        finding.status = status
        finding.status_updated_at = now
        finding.updated_at = now
        self.save(finding)
        return finding

    def get(self, finding_id: str) -> dict | None:
        with get_connection() as connection:

            row = connection.execute(
                """
                SELECT *
                FROM findings
                WHERE finding_id = ?
                """,
                (finding_id,),
            ).fetchone()

            # Outside the signed-in user's workspaces, the finding does not exist.
            if row is None or not workspaces.allows_raw_fields(row["raw_fields"]):
                return None

            provenance_rows = connection.execute(
                """
                SELECT *
                FROM intelligence_provenance
                WHERE finding_id = ?
                ORDER BY id
                """,
                (finding_id,),
            ).fetchall()

            return {
                "finding": dict(row),
                "intelligence_provenance": [
                    dict(item)
                    for item in provenance_rows
                ],
            }

    def list_all(self) -> list[CanonicalFinding]:
        with get_connection() as connection:
            rows = connection.execute(
                """
                SELECT finding_id
                FROM findings
                ORDER BY updated_at DESC
                """
            ).fetchall()

        findings = []
        for row in rows:
            finding = self.get_canonical(row["finding_id"])
            if finding is not None:
                findings.append(finding)

        return findings

    def index_by_fingerprint(self) -> dict:
        """Stored report findings by finding_fingerprint()."""
        index = {}
        for finding in self.list_all():
            fingerprint = finding_fingerprint(finding)
            if fingerprint is not None:
                index.setdefault(fingerprint, finding)
        return index

    def list_prioritized(self) -> list[CanonicalFinding]:
        findings = self.list_all()

        priority_order = {
            "HIGH": 0,
            "MEDIUM": 1,
            "LOW": 2,
        }

        return sorted(
            findings,
            key=lambda finding: (
                priority_order.get(
                    finding.assessment.priority.value
                    if finding.assessment.priority
                    else "LOW",
                    3,
                ),
                -(finding.assessment.astra_score or 0),
                -(finding.assessment.confidence or 0),
                finding.finding_id,
            ),
        )

    def get_canonical(self, finding_id: str) -> CanonicalFinding | None:
        result = self.get(finding_id)

        if result is None:
            return None

        row = result["finding"]
        raw_fields = json.loads(row["raw_fields"] or "{}")

        provenance = [
            IntelligenceProvenance(
                source=item["source"],
                source_record_id=item["source_record_id"],
                source_url=item["source_url"],
                source_version=item["source_version"],
                retrieved_at=item["retrieved_at"],
                status=item["status"],
                fields=json.loads(item["fields"]),
                metadata=json.loads(item["metadata"]),
            )
            for item in result["intelligence_provenance"]
        ]

        return CanonicalFinding(
            finding_id=row["finding_id"],
            title=row["title"],
            description=row["description"],

            vulnerability=VulnerabilityContext(
                cve_id=row["cve_id"],
                cwe_id=row["cwe_id"],
                cvss_score=row["cvss_score"],
                cvss_vector=row["cvss_vector"],
                reported_severity=raw_fields.get("severity"),
            ),

            asset=AssetContext(
                asset_id=row["asset_id"],
                asset_name=row["asset_name"],
                asset_ip=row["asset_ip"],
                hostname=row["hostname"],
                port=row["port"],
                protocol=row["protocol"],
                criticality=row["asset_criticality"],
                internet_facing=_int_to_bool(row["internet_facing"]),
                data_sensitivity=row["data_sensitivity"],
            ),

            threat=ThreatContext(
                epss_score=row["epss_score"],
                kev_listed=_int_to_bool(row["kev_listed"]),
                exploit_demonstrated=raw_fields.get("exploitation_demonstrated"),
                exploited_in_wild=_int_to_bool(row["exploited_in_wild"]),
                cti_available=_int_to_bool(row["cti_available"]),
                attack_technique=row["attack_technique"],
            ),

            impact=ImpactContext(
                confidentiality=row["confidentiality_impact"],
                integrity=row["integrity_impact"],
                availability=row["availability_impact"],
            ),

            assessment=AssessmentContext(
                priority=(
                    AstraPriority(row["astra_priority"])
                    if row["astra_priority"]
                    else None
                ),
                astra_score=row["astra_score"],
                confidence=row["confidence"],
                reasons=json.loads(row["assessment_reasons"]),
                factors=json.loads(row["assessment_factors"] or "[]"),
                model_version=row["model_version"],
            ),

            analyst_review=AnalystReview(
                status=ReviewStatus(row["review_status"]),
                decision=(
                    AnalystDecision(row["analyst_decision"])
                    if row["analyst_decision"]
                    else None
                ),
                priority=(
                    AstraPriority(row["analyst_priority"])
                    if row["analyst_priority"]
                    else None
                ),
                notes=row["analyst_notes"],
                reviewed_at=row["reviewed_at"],
            ),

            source_name=row["source_name"],
            source_document=row["source_document"],
            raw_fields=raw_fields,
            intelligence_provenance=provenance,
            extraction_confidence=row["extraction_confidence"],
            requires_review=bool(row["requires_review"]),
            status=FindingStatus(row["status"] or "open"),
            status_updated_at=row["status_updated_at"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )


    def create_attack_path(
        self,
        finding_id: str,
        path_name: str,
        relationship: str,
        source_asset: str | None = None,
        target_asset: str | None = None,
        attack_stage: str | None = None,
        technique_id: str | None = None,
        technique_name: str | None = None,
        evidence: str | None = None,
        confidence: int | None = None,
    ) -> dict:
        from datetime import datetime, timezone

        now = datetime.now(timezone.utc).isoformat()

        with get_connection() as connection:
            finding_exists = connection.execute(
                "SELECT 1 FROM findings WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()

            if finding_exists is None:
                raise ValueError(f"Finding not found: {finding_id}")

            cursor = connection.execute(
                """
                INSERT INTO attack_paths (
                    finding_id,
                    path_name,
                    source_asset,
                    target_asset,
                    attack_stage,
                    technique_id,
                    technique_name,
                    relationship,
                    evidence,
                    confidence,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding_id,
                    path_name,
                    source_asset,
                    target_asset,
                    attack_stage,
                    technique_id,
                    technique_name,
                    relationship,
                    evidence,
                    confidence,
                    now,
                    now,
                ),
            )

            row = connection.execute(
                """
                SELECT *
                FROM attack_paths
                WHERE id = ?
                """,
                (cursor.lastrowid,),
            ).fetchone()

            return dict(row)

    def list_attack_paths(
        self,
        finding_id: str,
    ) -> list[dict]:
        with get_connection() as connection:
            rows = connection.execute(
                """
                SELECT *
                FROM attack_paths
                WHERE finding_id = ?
                ORDER BY id ASC
                """,
                (finding_id,),
            ).fetchall()

            return [dict(row) for row in rows]

    def delete_attack_path(
        self,
        path_id: int,
    ) -> bool:
        with get_connection() as connection:
            cursor = connection.execute(
                """
                DELETE FROM attack_paths
                WHERE id = ?
                """,
                (path_id,),
            )

            return cursor.rowcount > 0

    def create_remediation_action(
        self,
        finding_id: str,
        action_title: str,
        action_description: str | None = None,
        remediation_type: str | None = None,
        owner: str | None = None,
        priority: str | None = None,
        notes: str | None = None,
    ) -> dict:
        from datetime import datetime, timezone

        now = datetime.now(timezone.utc).isoformat()

        with get_connection() as connection:
            finding_exists = connection.execute(
                "SELECT 1 FROM findings WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()

            if finding_exists is None:
                raise ValueError(f"Finding not found: {finding_id}")

            cursor = connection.execute(
                """
                INSERT INTO remediation_actions (
                    finding_id,
                    action_title,
                    action_description,
                    remediation_type,
                    owner,
                    status,
                    priority,
                    notes,
                    created_at,
                    updated_at,
                    completed_at
                )
                VALUES (?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, NULL)
                """,
                (
                    finding_id,
                    action_title,
                    action_description,
                    remediation_type,
                    owner,
                    priority,
                    notes,
                    now,
                    now,
                ),
            )

            row = connection.execute(
                """
                SELECT *
                FROM remediation_actions
                WHERE id = ?
                """,
                (cursor.lastrowid,),
            ).fetchone()

            return dict(row)

    def list_remediation_actions(
        self,
        finding_id: str,
    ) -> list[dict]:
        with get_connection() as connection:
            rows = connection.execute(
                """
                SELECT *
                FROM remediation_actions
                WHERE finding_id = ?
                ORDER BY
                    CASE status
                        WHEN 'open' THEN 1
                        WHEN 'in_progress' THEN 2
                        WHEN 'completed' THEN 3
                        ELSE 4
                    END,
                    id ASC
                """,
                (finding_id,),
            ).fetchall()

            return [dict(row) for row in rows]

    def update_remediation_action(
        self,
        action_id: int,
        status: str,
        owner: str | None = None,
        notes: str | None = None,
    ) -> dict | None:
        from datetime import datetime, timezone

        now = datetime.now(timezone.utc).isoformat()
        completed_at = now if status == "completed" else None

        with get_connection() as connection:
            existing = connection.execute(
                """
                SELECT *
                FROM remediation_actions
                WHERE id = ?
                """,
                (action_id,),
            ).fetchone()

            if existing is None:
                return None

            updated_owner = (
                owner
                if owner is not None
                else existing["owner"]
            )

            updated_notes = (
                notes
                if notes is not None
                else existing["notes"]
            )

            connection.execute(
                """
                UPDATE remediation_actions
                SET
                    status = ?,
                    owner = ?,
                    notes = ?,
                    updated_at = ?,
                    completed_at = ?
                WHERE id = ?
                """,
                (
                    status,
                    updated_owner,
                    updated_notes,
                    now,
                    completed_at,
                    action_id,
                ),
            )

            row = connection.execute(
                """
                SELECT *
                FROM remediation_actions
                WHERE id = ?
                """,
                (action_id,),
            ).fetchone()

            return dict(row)

    def create_or_update_sla(
        self,
        finding_id: str,
        priority: str,
        sla_days: int,
        due_date: str | None = None,
    ) -> dict:
        from datetime import datetime, timedelta, timezone

        now = datetime.now(timezone.utc)

        if due_date is None:
            due_date = (
                now + timedelta(days=sla_days)
            ).isoformat()

        now_text = now.isoformat()

        with get_connection() as connection:
            finding_exists = connection.execute(
                "SELECT 1 FROM findings WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()

            if finding_exists is None:
                raise ValueError(f"Finding not found: {finding_id}")

            connection.execute(
                """
                INSERT INTO finding_sla (
                    finding_id,
                    priority,
                    sla_days,
                    due_date,
                    status,
                    completed_at,
                    overdue,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?, 'open', NULL, 0, ?, ?)
                ON CONFLICT(finding_id)
                DO UPDATE SET
                    priority = excluded.priority,
                    sla_days = excluded.sla_days,
                    due_date = excluded.due_date,
                    status = 'open',
                    completed_at = NULL,
                    overdue = 0,
                    updated_at = excluded.updated_at
                """,
                (
                    finding_id,
                    priority,
                    sla_days,
                    due_date,
                    now_text,
                    now_text,
                ),
            )

            row = connection.execute(
                """
                SELECT *
                FROM finding_sla
                WHERE finding_id = ?
                """,
                (finding_id,),
            ).fetchone()

            return dict(row)

    def get_sla(
        self,
        finding_id: str,
    ) -> dict | None:
        with get_connection() as connection:
            row = connection.execute(
                """
                SELECT *
                FROM finding_sla
                WHERE finding_id = ?
                """,
                (finding_id,),
            ).fetchone()

            return dict(row) if row is not None else None

    def update_sla_status(
        self,
        finding_id: str,
        status: str,
        overdue: bool = False,
    ) -> dict | None:
        from datetime import datetime, timezone

        now = datetime.now(timezone.utc).isoformat()
        completed_at = now if status == "completed" else None

        with get_connection() as connection:
            existing = connection.execute(
                """
                SELECT *
                FROM finding_sla
                WHERE finding_id = ?
                """,
                (finding_id,),
            ).fetchone()

            if existing is None:
                return None

            connection.execute(
                """
                UPDATE finding_sla
                SET
                    status = ?,
                    overdue = ?,
                    completed_at = ?,
                    updated_at = ?
                WHERE finding_id = ?
                """,
                (
                    status,
                    int(overdue),
                    completed_at,
                    now,
                    finding_id,
                ),
            )

            row = connection.execute(
                """
                SELECT *
                FROM finding_sla
                WHERE finding_id = ?
                """,
                (finding_id,),
            ).fetchone()

            return dict(row)

    def list_sla_records(self) -> list[dict]:
        with get_connection() as connection:
            rows = connection.execute(
                """
                SELECT *
                FROM finding_sla
                ORDER BY
                    CASE status
                        WHEN 'open' THEN 1
                        WHEN 'in_progress' THEN 2
                        WHEN 'completed' THEN 3
                        ELSE 4
                    END,
                    due_date ASC
                """
            ).fetchall()

            return [dict(row) for row in rows]


def _finding_row(finding: CanonicalFinding) -> dict:
    """The `findings` table row for a canonical finding."""
    review = finding.analyst_review
    assessment = finding.assessment

    return {
        "finding_id": finding.finding_id,
        "title": finding.title,
        "description": finding.description,

        "cve_id": finding.vulnerability.cve_id,
        "cwe_id": finding.vulnerability.cwe_id,
        "cvss_score": finding.vulnerability.cvss_score,
        "cvss_vector": finding.vulnerability.cvss_vector,

        "asset_id": finding.asset.asset_id,
        "asset_name": finding.asset.asset_name,
        "asset_ip": finding.asset.asset_ip,
        "hostname": finding.asset.hostname,
        "port": finding.asset.port,
        "protocol": finding.asset.protocol,

        "asset_criticality": finding.asset.criticality,
        "internet_facing": _bool_to_int(finding.asset.internet_facing),
        "data_sensitivity": finding.asset.data_sensitivity,

        "epss_score": finding.threat.epss_score,
        "kev_listed": _bool_to_int(finding.threat.kev_listed),
        "exploited_in_wild": _bool_to_int(finding.threat.exploited_in_wild),
        "cti_available": _bool_to_int(finding.threat.cti_available),
        "attack_technique": finding.threat.attack_technique,

        "confidentiality_impact": finding.impact.confidentiality,
        "integrity_impact": finding.impact.integrity,
        "availability_impact": finding.impact.availability,

        "astra_priority": assessment.priority.value if assessment.priority else None,
        "astra_score": assessment.astra_score,
        "confidence": assessment.confidence,
        "assessment_reasons": json.dumps(assessment.reasons),
        "assessment_factors": json.dumps(
            [factor.model_dump() for factor in assessment.factors]
        ),
        "model_version": assessment.model_version,

        "review_status": review.status.value,
        "analyst_decision": review.decision.value if review.decision else None,
        "analyst_priority": review.priority.value if review.priority else None,
        "analyst_notes": review.notes,
        "reviewed_at": review.reviewed_at.isoformat() if review.reviewed_at else None,

        "status": finding.status.value,
        "status_updated_at": (
            finding.status_updated_at.isoformat()
            if finding.status_updated_at
            else None
        ),

        "source_name": finding.source_name,
        "source_document": finding.source_document,

        "extraction_confidence": finding.extraction_confidence,
        "requires_review": int(finding.requires_review),

        "raw_fields": json.dumps(_raw_fields(finding)),

        "created_at": finding.created_at.isoformat(),
        "updated_at": finding.updated_at.isoformat(),
    }

def _raw_fields(finding: CanonicalFinding) -> dict:
    """
    Source fields, plus the report-derived scoring inputs that have no
    column of their own (reported severity, exploitation by the assessor).
    """
    raw = dict(finding.raw_fields or {})
    if finding.vulnerability.reported_severity:
        raw["severity"] = finding.vulnerability.reported_severity
    if finding.threat.exploit_demonstrated is not None:
        raw["exploitation_demonstrated"] = finding.threat.exploit_demonstrated
    return raw


def _bool_to_int(value: bool | None) -> int | None:
    if value is None:
        return None
    return int(value)


def _int_to_bool(value: int | None) -> bool | None:
    if value is None:
        return None
    return bool(value)





# ============================================================
# Report re-uploads
# ============================================================

def finding_fingerprint(finding: CanonicalFinding) -> tuple | None:
    """
    Identity of a report finding across uploads: the organisation, its
    title, the CVEs the report listed, and the asset and port it was
    found on. None for
    findings that did not come from a report.
    """
    if finding.source_name != "VAPT_REPORT":
        return None

    raw = finding.raw_fields or {}
    title = re.sub(r"[^a-z0-9]", "", (finding.title or "").lower())
    # Only the CVEs the report itself listed: a CVE ASTRA worked out later
    # (from a product version) must not make the next upload of the same
    # report look like a different finding.
    listed = raw["cves"] if "cves" in raw else [finding.vulnerability.cve_id]
    cves = tuple(sorted(str(cve).upper() for cve in (listed or []) if cve))
    asset = (
        finding.asset.asset_ip
        or finding.asset.hostname
        or ""
    ).lower()

    if not title and not cves:
        return None

    # Two organisations can share private addresses (10.0.0.5), so the
    # organisation is part of a finding's identity.
    organisation = (raw.get("organisation") or "").strip().lower()

    return (organisation, title, cves, asset, finding.asset.port)


def carry_over_history(existing: CanonicalFinding, new: CanonicalFinding) -> None:
    """Make `new` an update of `existing`: same ID, review and lifecycle."""
    new.finding_id = existing.finding_id
    new.analyst_review = existing.analyst_review
    new.status = existing.status
    new.status_updated_at = existing.status_updated_at
    new.created_at = existing.created_at
