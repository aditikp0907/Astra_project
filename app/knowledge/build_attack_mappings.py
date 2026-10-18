"""
Build data/knowledge/attack_mappings.json from MITRE CTID's
"CISA KEV to ATT&CK" mappings (Mappings Explorer, Apache-2.0).

    python -m app.knowledge.build_attack_mappings [path-or-url]

The source maps each KEV vulnerability to the ATT&CK techniques used to
exploit it (exploitation_technique) and what it gives an attacker
(primary_impact, secondary_impact), written by CTID analysts. Two things
are kept:

- cves: the expert mapping for each CVE, used as is.
- classes: for each vulnerability class (SQL injection, XSS, ...), how often
  each technique appears across that class's CVEs. ASTRA uses this only to
  suggest techniques for findings that have no mapped CVE, and says so.
"""

import json
import sys
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

SOURCE_URL = (
    "https://raw.githubusercontent.com/center-for-threat-informed-defense/"
    "mappings-explorer/main/mappings/kev/attack-16.1/kev-07.28.2025/enterprise/"
    "kev-07.28.2025_attack-16.1-enterprise.json"
)
OUTPUT = Path(__file__).resolve().parents[2] / "data" / "knowledge" / "attack_mappings.json"
ROLES = ("exploitation_technique", "primary_impact", "secondary_impact")
# Per class and role, keep techniques seen in at least this share of CVEs.
MIN_CLASS_SHARE = 0.15
MAX_PER_ROLE = 3


def load(source: str) -> dict:
    if source.startswith("https://"):
        with urllib.request.urlopen(source, timeout=120) as response:  # nosec B310
            return json.loads(response.read().decode("utf-8"))
    return json.loads(Path(source).read_text(encoding="utf-8"))


def build(data: dict) -> dict:
    objects = [
        item
        for item in data["mapping_objects"]
        if item.get("mapping_type") in ROLES and item.get("attack_object_id")
    ]

    cves: dict[str, list[dict]] = defaultdict(list)
    names: dict[str, str] = {}
    class_cves: dict[str, set[str]] = defaultdict(set)
    class_counts: dict[str, dict[str, Counter]] = defaultdict(lambda: defaultdict(Counter))

    for item in objects:
        cve = item["capability_id"].upper()
        technique = item["attack_object_id"]
        role = item["mapping_type"]
        group = item.get("capability_group") or "other"
        names[technique] = item.get("attack_object_name") or technique
        entry = {"technique": technique, "role": role}
        if entry not in cves[cve]:
            cves[cve].append(entry)
        class_cves[group].add(cve)
        class_counts[group][role][technique] += 1

    classes = {}
    for group, roles in class_counts.items():
        total = len(class_cves[group])
        classes[group] = {"cves": total}
        for role in ROLES:
            common = [
                {"technique": technique, "share": round(count / total, 2)}
                for technique, count in roles[role].most_common(MAX_PER_ROLE)
                if count / total >= MIN_CLASS_SHARE
            ]
            if common:
                classes[group][role] = common

    metadata = data.get("metadata", {})
    return {
        "source": "MITRE Center for Threat-Informed Defense, Mappings Explorer: CISA KEV to ATT&CK",
        "source_url": "https://center-for-threat-informed-defense.github.io/mappings-explorer/",
        "license": "Apache-2.0",
        "attack_version": metadata.get("attack_version"),
        "kev_version": metadata.get("mapping_framework_version"),
        "technique_names": dict(sorted(names.items())),
        "cves": dict(sorted(cves.items())),
        "classes": dict(sorted(classes.items())),
    }


def main() -> None:
    source = sys.argv[1] if len(sys.argv) > 1 else SOURCE_URL
    result = build(load(source))
    OUTPUT.write_text(json.dumps(result, indent=1, sort_keys=False), encoding="utf-8")
    print(
        f"Wrote {OUTPUT}: {len(result['cves'])} CVEs, "
        f"{len(result['classes'])} vulnerability classes, "
        f"ATT&CK {result['attack_version']}, KEV {result['kev_version']}"
    )


if __name__ == "__main__":
    main()
