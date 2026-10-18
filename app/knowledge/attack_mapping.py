"""
MITRE ATT&CK techniques for a finding, with the basis for each.

In order of strength, and only the strongest available basis is used:

1. "cve": the finding's CVE (or one the report or its product version
   points to) is in MITRE CTID's expert "CISA KEV to ATT&CK" mapping.
2. "definition": the weakness is exactly what an ATT&CK technique
   describes (default credentials -> T1078.001 Default Accounts).
3. "class": techniques common for the vulnerability class across CTID's
   mapped CVEs, only for classes with enough examples, as a suggestion.

These are suggestions for the analyst. They never change the ASTRA score
(mapping metadata is not risk evidence; see docs/SCORING_MODEL.md), and
the analyst confirms a technique on the finding page.
"""

import json
import sqlite3
from functools import lru_cache
from pathlib import Path

from app.knowledge.weakness import classify, group_for_cwe

DATA_DIR = Path(__file__).resolve().parents[2] / "data" / "knowledge"
MAPPINGS_PATH = DATA_DIR / "attack_mappings.json"
MITRE_DB_PATH = DATA_DIR / "mitre.db"

# A class needs this many mapped CVEs before its techniques are suggested.
MIN_CLASS_CVES = 5
MAX_SUGGESTIONS = 6

ROLE_ORDER = {"exploitation_technique": 0, "primary_impact": 1, "secondary_impact": 2}

# Weaknesses that are the subject of an ATT&CK technique's own definition.
DEFINITIONS: dict[str, list[tuple[str, str]]] = {
    "CWE-1392": [("T1078.001", "exploitation_technique")],  # Default Accounts
    "CWE-798": [("T1078", "exploitation_technique"), ("T1552.001", "primary_impact")],
    "CWE-521": [("T1110", "exploitation_technique")],  # Brute Force
    "CWE-294": [("T1557.001", "exploitation_technique")],  # LLMNR/NBT-NS, SMB relay
    "CWE-319": [("T1040", "exploitation_technique")],  # Network Sniffing
    "CWE-326": [("T1557", "exploitation_technique")],  # Adversary-in-the-Middle
    "CWE-79": [("T1189", "exploitation_technique"), ("T1059.007", "primary_impact")],
    "CWE-434": [("T1190", "exploitation_technique"), ("T1505.003", "primary_impact")],  # Web Shell
}

SOURCES = {
    "cve": "MITRE CTID mapping of this CVE (CISA KEV to ATT&CK)",
    "definition": "ATT&CK technique definition for this weakness",
    "class": "Common for this vulnerability class in MITRE CTID mappings",
}


@lru_cache(maxsize=1)
def _mappings() -> dict:
    try:
        return json.loads(MAPPINGS_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"cves": {}, "classes": {}, "technique_names": {}}


@lru_cache(maxsize=2048)
def _technique(technique_id: str) -> tuple[str, list[str]]:
    """Name and tactics from the local ATT&CK index."""
    try:
        with sqlite3.connect(MITRE_DB_PATH) as connection:
            row = connection.execute(
                "SELECT name, tactic FROM mitre_techniques WHERE technique_id = ?",
                (technique_id,),
            ).fetchone()
    except sqlite3.Error:
        row = None
    if row:
        return row[0], [tactic for tactic in (row[1] or "").split(",") if tactic]
    return _mappings().get("technique_names", {}).get(technique_id, technique_id), []


def _entry(technique: str, role: str, basis: str, **extra) -> dict:
    name, tactics = _technique(technique)
    return {
        "technique_id": technique,
        "name": name,
        "tactics": tactics,
        "role": role,
        "basis": basis,
        "source": SOURCES[basis],
        **extra,
    }


def finding_cves(finding) -> list[str]:
    """The finding's CVE, then any others the report or version listed."""
    raw = finding.raw_fields or {}
    cves = [finding.vulnerability.cve_id]
    cves += [item.get("cve_id") for item in raw.get("related_cves") or [] if isinstance(item, dict)]
    cves += raw.get("cves") or []
    return [cve.upper() for cve in dict.fromkeys(cves) if cve]


def suggest(finding) -> list[dict]:
    data = _mappings()
    suggestions: list[dict] = []
    seen: set[str] = set()

    def add(entry: dict) -> None:
        if entry["technique_id"] not in seen and len(suggestions) < MAX_SUGGESTIONS:
            seen.add(entry["technique_id"])
            suggestions.append(entry)

    # 1. Expert mapping of the finding's CVEs.
    for cve in finding_cves(finding):
        for item in sorted(data["cves"].get(cve, []), key=lambda m: ROLE_ORDER.get(m["role"], 9)):
            add(_entry(item["technique"], item["role"], "cve", cve=cve))
    if suggestions:
        return suggestions

    # 2./3. From the weakness type.
    cwe = finding.vulnerability.cwe_id
    group = group_for_cwe(cwe)
    if cwe is None or group is None:
        weakness = classify(finding.title, finding.description)
        if weakness:
            cwe = cwe or weakness["cwe_id"]
            group = group or weakness["group"]

    for technique, role in DEFINITIONS.get((cwe or "").upper(), []):
        add(_entry(technique, role, "definition", cwe=cwe))
    if suggestions:
        return suggestions

    stats = data["classes"].get(group or "")
    if group and group != "other" and stats and stats.get("cves", 0) >= MIN_CLASS_CVES:
        for role in ("exploitation_technique", "primary_impact"):
            common = stats.get(role) or []
            if common:
                add(
                    _entry(
                        common[0]["technique"],
                        role,
                        "class",
                        cwe=cwe,
                        share=common[0]["share"],
                        class_cves=stats["cves"],
                    )
                )
    return suggestions
