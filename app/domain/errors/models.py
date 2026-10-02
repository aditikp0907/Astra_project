from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class AstraErrorCode(str, Enum):
    INVALID_INPUT = "invalid_input"
    NOT_FOUND = "not_found"
    SOURCE_UNAVAILABLE = "source_unavailable"
    TIMEOUT = "timeout"
    RATE_LIMITED = "rate_limited"
    PARSE_ERROR = "parse_error"
    OCR_ERROR = "ocr_error"
    VALIDATION_ERROR = "validation_error"
    MISSING_DATA = "missing_data"
    CONFLICT = "conflict"
    UNSUPPORTED_FORMAT = "unsupported_format"
    DATABASE_ERROR = "database_error"
    INTERNAL_ERROR = "internal_error"


class AstraError(BaseModel):
    code: AstraErrorCode
    message: str
    source: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    retryable: bool = False
