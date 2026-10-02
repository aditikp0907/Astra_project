from enum import Enum


class ErrorCode(str, Enum):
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
    INTERNAL_ERROR = "internal_error"
