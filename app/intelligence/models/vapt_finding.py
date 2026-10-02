from typing import Any

from pydantic import BaseModel, Field


class VAPTDocument(BaseModel):
    filename: str
    file_type: str
    source_name: str | None = None


class VAPTFinding(BaseModel):
    finding_id: str | None = None

    title: str | None = None
    description: str | None = None

    cve_id: str | None = None
    cwe_id: str | None = None
    cvss_score: float | None = None
    cvss_vector: str | None = None

    asset_name: str | None = None
    asset_ip: str | None = None
    hostname: str | None = None
    port: int | None = None
    protocol: str | None = None

    vendor_severity: str | None = None

    evidence: str | None = None
    remediation: str | None = None

    raw_fields: dict[str, Any] = Field(default_factory=dict)

    extraction_confidence: float = 0.0
    requires_review: bool = False

    document: VAPTDocument | None = None
