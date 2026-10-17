from enum import Enum


class AstraPriority(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class ReviewStatus(str, Enum):
    PENDING = "pending"
    REVIEWED = "reviewed"


class AnalystDecision(str, Enum):
    ACCEPT = "accept"
    MODIFY = "modify"
    REJECT = "reject"


class FindingStatus(str, Enum):
    """Where a finding is in its lifecycle."""

    OPEN = "open"
    IN_PROGRESS = "in_progress"
    REMEDIATED = "remediated"
    FALSE_POSITIVE = "false_positive"


# Findings that still carry risk: they are refreshed, counted and checked
# for decision integrity. Remediated and false-positive findings are closed.
ACTIVE_STATUSES = (FindingStatus.OPEN, FindingStatus.IN_PROGRESS)
