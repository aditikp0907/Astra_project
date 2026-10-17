from enum import Enum
from typing import Any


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


class AstraError(Exception):
    """
    Structured ASTRA application exception.

    It behaves as a normal Python exception while retaining
    structured fields for API responses, logging, and testing.
    """

    def __init__(
        self,
        *,
        code: AstraErrorCode,
        message: str,
        source: str | None = None,
        details: dict[str, Any] | None = None,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)

        self.code = code
        self.message = message
        self.source = source
        self.details = details or {}
        self.retryable = retryable

    def __str__(self) -> str:
        return self.message

    def model_dump(self, mode: str = "python") -> dict[str, Any]:
        """
        Pydantic-like serialization helper so the rest of ASTRA
        can serialize structured errors consistently.

        `mode` is accepted for Pydantic call compatibility; the output
        is already JSON-safe in every mode.
        """
        return {
            "code": self.code.value,
            "message": self.message,
            "source": self.source,
            "details": self.details,
            "retryable": self.retryable,
        }
