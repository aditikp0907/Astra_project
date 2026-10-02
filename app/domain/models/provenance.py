from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field


class IntelligenceProvenance(BaseModel):
    source: str
    source_record_id: str | None = None
    source_url: str | None = None
    source_version: str | None = None
    retrieved_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    status: str = "verified"
    fields: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
