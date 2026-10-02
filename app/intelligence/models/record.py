from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field


class IntelligenceRecord(BaseModel):
    cve_id: str
    source: str
    source_record_id: str | None = None
    status: str = "verified"

    data: dict[str, Any] = Field(default_factory=dict)

    retrieved_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    source_url: str | None = None
    source_version: str | None = None
