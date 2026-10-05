import json

from app.domain.models.canonical_finding import (
    AssetContext,
    AssessmentContext,
    AnalystReview,
    CanonicalFinding,
    ImpactContext,
    ThreatContext,
    VulnerabilityContext,
)
from app.domain.models.enums import AnalystDecision, AstraPriority, ReviewStatus
from app.domain.models.provenance import IntelligenceProvenance
from app.persistence.database import get_connection


class FindingRepository:

    def save(self, finding: CanonicalFinding) -> None:
        with get_connection() as connection:

            connection.execute(
                """
                INSERT OR REPLACE INTO findings (
                    finding_id,
                    title,
                    description,
                    cve_id,
                    cwe_id,
                    cvss_score,
                    cvss_vector,
                    asset_id,
                    asset_name,
                    asset_ip,
                    hostname,
                    port,
                    protocol,
                    asset_criticality,
                    internet_facing,
                    data_sensitivity,
                    epss_score,
                    kev_listed,
                    cti_available,
                    confidentiality_impact,
                    integrity_impact,
                    availability_impact,
                    astra_priority,
                    astra_score,
                    confidence,
                    assessment_reasons,
                    review_status,
                    analyst_decision,
                    analyst_notes,
                    reviewed_at,
                    source_name,
                    source_document,
                    extraction_confidence,
                    requires_review,
                    raw_fields,
                    created_at,
                    updated_at
                )
                VALUES (
                    :finding_id,
                    :title,
                    :description,
                    :cve_id,
                    :cwe_id,
                    :cvss_score,
                    :cvss_vector,
                    :asset_id,
                    :asset_name,
                    :asset_ip,
                    :hostname,
                    :port,
                    :protocol,
                    :asset_criticality,
                    :internet_facing,
                    :data_sensitivity,
                    :epss_score,
                    :kev_listed,
                    :cti_available,
                    :confidentiality_impact,
                    :integrity_impact,
                    :availability_impact,
                    :astra_priority,
                    :astra_score,
                    :confidence,
                    :assessment_reasons,
                    :review_status,
                    :analyst_decision,
                    :analyst_notes,
                    :reviewed_at,
                    :source_name,
                    :source_document,
                    :extraction_confidence,
                    :requires_review,
                    :raw_fields,
                    :created_at,
                    :updated_at
                )
                """,
                {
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
                    "internet_facing": _bool_to_int(
                        finding.asset.internet_facing
                    ),
                    "data_sensitivity": finding.asset.data_sensitivity,

                    "epss_score": finding.threat.epss_score,
                    "kev_listed": _bool_to_int(
                        finding.threat.kev_listed
                    ),
                    "cti_available": _bool_to_int(
                        finding.threat.cti_available
                    ),

                    "confidentiality_impact": finding.impact.confidentiality,
                    "integrity_impact": finding.impact.integrity,
                    "availability_impact": finding.impact.availability,

                    "astra_priority": (
                        finding.assessment.priority.value
                        if finding.assessment.priority
                        else None
                    ),
                    "astra_score": finding.assessment.astra_score,
                    "confidence": finding.assessment.confidence,
                    "assessment_reasons": json.dumps(finding.assessment.reasons),

                    "review_status": finding.analyst_review.status.value,
                    "analyst_decision": (
                        finding.analyst_review.decision.value
                        if finding.analyst_review.decision
                        else None
                    ),
                    "analyst_notes": finding.analyst_review.notes,
                    "reviewed_at": (
                        finding.analyst_review.reviewed_at.isoformat()
                        if finding.analyst_review.reviewed_at
                        else None
                    ),

                    "source_name": finding.source_name,
                    "source_document": finding.source_document,

                    "extraction_confidence": finding.extraction_confidence,
                    "requires_review": int(finding.requires_review),

                    "raw_fields": json.dumps(finding.raw_fields),

                    "created_at": finding.created_at.isoformat(),
                    "updated_at": finding.updated_at.isoformat(),
                },
            )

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

    def update_review(
        self,
        finding_id: str,
        decision: AnalystDecision,
        notes: str | None = None,
    ) -> CanonicalFinding | None:
        from datetime import datetime, timezone

        reviewed_at = datetime.now(timezone.utc).isoformat()

        with get_connection() as connection:
            cursor = connection.execute(
                """
                UPDATE findings
                SET
                    review_status = ?,
                    analyst_decision = ?,
                    analyst_notes = ?,
                    reviewed_at = ?,
                    updated_at = ?
                WHERE finding_id = ?
                """,
                (
                    ReviewStatus.REVIEWED.value,
                    decision.value,
                    notes,
                    reviewed_at,
                    reviewed_at,
                    finding_id,
                ),
            )

            if cursor.rowcount == 0:
                return None

        return self.get_canonical(finding_id)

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

            if row is None:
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
                cti_available=_int_to_bool(row["cti_available"]),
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
            ),

            analyst_review=AnalystReview(
                status=ReviewStatus(row["review_status"]),
                decision=(
                    AnalystDecision(row["analyst_decision"])
                    if row["analyst_decision"]
                    else None
                ),
                notes=row["analyst_notes"],
                reviewed_at=row["reviewed_at"],
            ),

            source_name=row["source_name"],
            source_document=row["source_document"],
            raw_fields=json.loads(row["raw_fields"]),
            intelligence_provenance=provenance,
            extraction_confidence=row["extraction_confidence"],
            requires_review=bool(row["requires_review"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )


def _bool_to_int(value: bool | None) -> int | None:
    if value is None:
        return None
    return int(value)


def _int_to_bool(value: int | None) -> bool | None:
    if value is None:
        return None
    return bool(value)
