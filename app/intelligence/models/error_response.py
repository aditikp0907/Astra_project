from pydantic import BaseModel, Field

from app.intelligence.models.errors import ErrorCode


class IntelligenceError(BaseModel):
    code: ErrorCode
    message: str
    source: str | None = None
    details: dict[str, str] = Field(default_factory=dict)
    retryable: bool = False
