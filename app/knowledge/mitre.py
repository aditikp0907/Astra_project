from pathlib import Path
import json

from app.domain.errors.models import AstraError, AstraErrorCode


BASE_DIR = Path(__file__).resolve().parents[2]
MITRE_DATASET_PATH = (
    BASE_DIR
    / "data"
    / "knowledge"
    / "mitre"
    / "enterprise-attack.json"
)


def load_mitre_dataset() -> dict:
    """Load the local MITRE ATT&CK Enterprise STIX dataset."""

    if not MITRE_DATASET_PATH.exists():
        raise AstraError(
            code=AstraErrorCode.NOT_FOUND,
            message="MITRE ATT&CK dataset was not found.",
            source="mitre",
            details={"path": str(MITRE_DATASET_PATH)},
            retryable=False,
        )

    try:
        with MITRE_DATASET_PATH.open("r", encoding="utf-8") as file:
            data = json.load(file)

    except json.JSONDecodeError as exc:
        raise AstraError(
            code=AstraErrorCode.PARSE_ERROR,
            message="MITRE ATT&CK dataset contains invalid JSON.",
            source="mitre",
            details={"path": str(MITRE_DATASET_PATH)},
            retryable=False,
        ) from exc

    except OSError as exc:
        raise AstraError(
            code=AstraErrorCode.SOURCE_UNAVAILABLE,
            message="Unable to read the MITRE ATT&CK dataset.",
            source="mitre",
            details={"path": str(MITRE_DATASET_PATH)},
            retryable=True,
        ) from exc

    if not isinstance(data, dict):
        raise AstraError(
            code=AstraErrorCode.VALIDATION_ERROR,
            message="MITRE ATT&CK dataset has an invalid structure.",
            source="mitre",
            details={"expected": "STIX bundle object"},
            retryable=False,
        )

    if data.get("type") != "bundle":
        raise AstraError(
            code=AstraErrorCode.VALIDATION_ERROR,
            message="MITRE ATT&CK dataset is not a valid STIX bundle.",
            source="mitre",
            details={"type": data.get("type")},
            retryable=False,
        )

    objects = data.get("objects")

    if not isinstance(objects, list):
        raise AstraError(
            code=AstraErrorCode.VALIDATION_ERROR,
            message="MITRE ATT&CK dataset does not contain a valid object collection.",
            source="mitre",
            details={"field": "objects"},
            retryable=False,
        )

    return data


def get_mitre_objects() -> list[dict]:
    """Return all valid STIX objects from the local MITRE dataset."""

    data = load_mitre_dataset()
    objects = data["objects"]

    valid_objects = [
        obj
        for obj in objects
        if isinstance(obj, dict) and obj.get("type") and obj.get("id")
    ]

    if not valid_objects:
        raise AstraError(
            code=AstraErrorCode.MISSING_DATA,
            message="MITRE ATT&CK dataset contains no usable STIX objects.",
            source="mitre",
            details={"path": str(MITRE_DATASET_PATH)},
            retryable=False,
        )

    return valid_objects


def get_attack_pattern(technique_id: str) -> dict | None:
    """Find an ATT&CK technique or sub-technique by external ID."""

    if not isinstance(technique_id, str):
        raise AstraError(
            code=AstraErrorCode.INVALID_INPUT,
            message="MITRE technique ID must be a string.",
            source="mitre",
            details={"field": "technique_id"},
            retryable=False,
        )

    technique_id = technique_id.strip().upper()

    if not technique_id.startswith("T"):
        raise AstraError(
            code=AstraErrorCode.INVALID_INPUT,
            message="MITRE technique ID must start with T.",
            source="mitre",
            details={"technique_id": technique_id},
            retryable=False,
        )

    for obj in get_mitre_objects():
        if obj.get("type") != "attack-pattern":
            continue

        for reference in obj.get("external_references", []):
            if reference.get("external_id", "").upper() == technique_id:
                return obj

    return None
