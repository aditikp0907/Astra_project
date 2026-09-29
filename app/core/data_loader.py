import json
from pathlib import Path
from pydantic import ValidationError

from app.models.vulnerability import Vulnerability


def load_findings(file_path: str) -> list[Vulnerability]:
    """
    Load vulnerability findings from a JSON file
    and validate every finding using the Vulnerability model.
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Finding file not found: {path}"
        )

    if path.suffix.lower() != ".json":
        raise ValueError(
            f"Unsupported file format: {path.suffix}. "
            "Only JSON files are supported."
        )

    try:
        with path.open("r", encoding="utf-8") as file:
            data = json.load(file)

    except json.JSONDecodeError as error:
        raise ValueError(
            f"Invalid JSON in {path}: {error}"
        ) from error

    if not isinstance(data, list):
        raise ValueError(
            "Finding file must contain a JSON list."
        )

    findings = []

    for index, item in enumerate(data, start=1):
        if not isinstance(item, dict):
            raise ValueError(
                f"Finding #{index} must be a JSON object."
            )

        try:
            finding = Vulnerability.model_validate(item)
            findings.append(finding)

        except ValidationError as error:
            raise ValueError(
                f"Validation failed for finding #{index}: {error}"
            ) from error

    return findings
