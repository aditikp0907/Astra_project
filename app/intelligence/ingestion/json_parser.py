import json
from pathlib import Path
from typing import Any

from app.intelligence.models.vapt_finding import VAPTDocument, VAPTFinding


def load_json_report(file_path: str) -> list[VAPTFinding]:
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Report not found: {file_path}")

    if path.suffix.lower() != ".json":
        raise ValueError("Only JSON files are supported by this parser.")

    with path.open("r", encoding="utf-8-sig") as file:
        data: Any = json.load(file)

    if isinstance(data, list):
        records = data
    elif isinstance(data, dict):
        records = data.get("findings", data.get("vulnerabilities", [data]))
    else:
        raise ValueError("JSON report must contain an object or list.")

    if not isinstance(records, list):
        raise ValueError("Findings section must be a list.")

    document = VAPTDocument(
        filename=path.name,
        file_type="json",
    )

    findings: list[VAPTFinding] = []

    for record in records:
        if not isinstance(record, dict):
            continue

        finding = VAPTFinding(
            raw_fields=record,
            document=document,
        )

        findings.append(finding)

    return findings

