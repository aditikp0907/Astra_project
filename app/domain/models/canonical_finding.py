from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field

from app.domain.models.provenance import IntelligenceProvenance

from app.domain.models.enums import (
    ACTIVE_STATUSES,
    AnalystDecision,
    AstraPriority,
    FindingStatus,
    ReviewStatus,
)


class VulnerabilityContext(BaseModel):
    cve_id: str | None = None
    cwe_id: str | None = None
    cvss_score: float | None = None
    cvss_vector: str | None = None
    # The severity the VAPT report assigned (CRITICAL/HIGH/MEDIUM/LOW/INFO).
    # Used only when there is no CVSS score; never replaces one.
    reported_severity: str | None = None


class AssetContext(BaseModel):
    asset_id: str | None = None
    asset_name: str | None = None
    asset_ip: str | None = None
    hostname: str | None = None
    port: int | None = None
    protocol: str | None = None

    criticality: str | None = None
    internet_facing: bool | None = None
    data_sensitivity: str | None = None


class ThreatContext(BaseModel):
    epss_score: float | None = None
    kev_listed: bool | None = None
    # The assessor exploited the issue on this asset during the test.
    exploit_demonstrated: bool | None = None
    cti_available: bool | None = None
    exploited_in_wild: bool | None = None
    threat_actor: str | None = None
    campaign: str | None = None
    malware: str | None = None
    attack_technique: str | None = None
    cti_source: str | None = None
    cti_confidence: float | None = None


class ImpactContext(BaseModel):
    confidentiality: str | None = None
    integrity: str | None = None
    availability: str | None = None


class AssessmentFactor(BaseModel):
    """One scored input of the ASTRA model, kept for explainability."""

    name: str
    value: float
    weight: float
    contribution: float
    source: str  # "observed" or "default"
    detail: str


class AssessmentContext(BaseModel):
    priority: AstraPriority | None = None
    astra_score: int | None = None
    confidence: int | None = None
    reasons: list[str] = Field(default_factory=list)
    factors: list[AssessmentFactor] = Field(default_factory=list)
    model_version: str | None = None


class AnalystReview(BaseModel):
    status: ReviewStatus = ReviewStatus.PENDING
    decision: AnalystDecision | None = None
    # The analyst's own priority when they change ASTRA's recommendation.
    # Kept beside ASTRA's priority, never written over it.
    priority: AstraPriority | None = None
    notes: str | None = None
    reviewed_at: datetime | None = None


class CanonicalFinding(BaseModel):
    """
    ASTRA's vendor-neutral representation of a security finding.

    VAPT reports, enrichment sources, APIs, and future browser
    extensions should eventually map into this model.
    """

    finding_id: str
    title: str | None = None
    description: str | None = None

    vulnerability: VulnerabilityContext = Field(
        default_factory=VulnerabilityContext
    )

    asset: AssetContext = Field(
        default_factory=AssetContext
    )

    threat: ThreatContext = Field(
        default_factory=ThreatContext
    )

    impact: ImpactContext = Field(
        default_factory=ImpactContext
    )

    assessment: AssessmentContext = Field(
        default_factory=AssessmentContext
    )

    analyst_review: AnalystReview = Field(
        default_factory=AnalystReview
    )

    source_name: str | None = None
    source_document: str | None = None

    raw_fields: dict[str, Any] = Field(default_factory=dict)
    intelligence_provenance: list["IntelligenceProvenance"] = Field(default_factory=list)

    extraction_confidence: float | None = None
    requires_review: bool = False

    status: FindingStatus = FindingStatus.OPEN
    status_updated_at: datetime | None = None

    @property
    def is_active(self) -> bool:
        """Open or in remediation; closed findings carry no current risk."""
        return self.status in ACTIVE_STATUSES

    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    updated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )


