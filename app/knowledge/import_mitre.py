import json
import sqlite3
import sys
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]

JSON_PATH = (
    BASE_DIR
    / "data"
    / "knowledge"
    / "mitre"
    / "enterprise-attack.json"
)

DB_PATH = (
    BASE_DIR
    / "data"
    / "knowledge"
    / "mitre.db"
)


def show_progress(phase, current, total, width=40):
    if total <= 0:
        percent = 100
    else:
        percent = int((current / total) * 100)

    filled = int(width * current / total) if total else width
    bar = "¦" * filled + "¦" * (width - filled)

    sys.stdout.write(
        f"\r{phase:<24} [{bar}] {percent:3d}% "
        f"{current}/{total}"
    )
    sys.stdout.flush()

    if current >= total:
        print()


connection = None

try:
    print("Loading MITRE ATT&CK dataset...")

    with JSON_PATH.open("r", encoding="utf-8") as file:
        data = json.load(file)

    objects = data.get("objects", [])

    if not isinstance(objects, list) or not objects:
        raise ValueError("MITRE dataset contains no usable objects.")

    print("Objects found:", len(objects))
    print()

    connection = sqlite3.connect(DB_PATH)
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("BEGIN")

    object_count = 0
    technique_count = 0
    relationship_count = 0

    # ---------------------------------------------------------
    # PHASE 1 — OBJECTS
    # ---------------------------------------------------------

    print("Phase 1/3 — Importing STIX objects")

    total_objects = len(objects)

    for index, obj in enumerate(objects, start=1):

        if not isinstance(obj, dict):
            continue

        stix_id = obj.get("id")
        object_type = obj.get("type")

        if not stix_id or not object_type:
            continue

        external_id = None

        for reference in obj.get("external_references", []):
            if isinstance(reference, dict):
                candidate = reference.get("external_id")

                if candidate:
                    external_id = candidate
                    break

        connection.execute(
            """
            INSERT OR REPLACE INTO mitre_objects (
                stix_id,
                object_type,
                name,
                description,
                external_id,
                created,
                modified
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                stix_id,
                object_type,
                obj.get("name"),
                obj.get("description"),
                external_id,
                obj.get("created"),
                obj.get("modified"),
            ),
        )

        object_count += 1

        if index == 1 or index % 100 == 0 or index == total_objects:
            show_progress(
                "Objects",
                index,
                total_objects,
            )

    # ---------------------------------------------------------
    # PHASE 2 — TECHNIQUES
    # ---------------------------------------------------------

    attack_patterns = [
        obj
        for obj in objects
        if isinstance(obj, dict)
        and obj.get("type") == "attack-pattern"
    ]

    print("Phase 2/3 — Importing ATT&CK techniques")

    total_techniques = len(attack_patterns)

    for index, obj in enumerate(attack_patterns, start=1):

        stix_id = obj.get("id")
        name = obj.get("name")

        if not stix_id or not name:
            continue

        technique_id = None

        for reference in obj.get("external_references", []):
            if isinstance(reference, dict):
                candidate = reference.get("external_id")

                if candidate and candidate.startswith("T"):
                    technique_id = candidate.upper()
                    break

        if not technique_id:
            continue

        kill_chain_phases = obj.get("kill_chain_phases", [])

        tactics = []

        for phase in kill_chain_phases:
            if isinstance(phase, dict):
                tactic = phase.get("phase_name")

                if tactic:
                    tactics.append(tactic)

        platforms = obj.get("x_mitre_platforms", [])

        if not isinstance(platforms, list):
            platforms = []

        connection.execute(
            """
            INSERT OR REPLACE INTO mitre_techniques (
                technique_id,
                stix_id,
                name,
                description,
                tactic,
                platforms,
                is_subtechnique,
                version,
                modified,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                technique_id,
                stix_id,
                name,
                obj.get("description"),
                ",".join(tactics),
                ",".join(str(platform) for platform in platforms),
                1 if obj.get("x_mitre_is_subtechnique") else 0,
                obj.get("x_mitre_version"),
                obj.get("modified"),
                obj.get("created"),
            ),
        )

        technique_count += 1

        if index == 1 or index % 25 == 0 or index == total_techniques:
            show_progress(
                "Techniques",
                index,
                total_techniques,
            )

    # ---------------------------------------------------------
    # PHASE 3 — RELATIONSHIPS
    # ---------------------------------------------------------

    relationships = [
        obj
        for obj in objects
        if isinstance(obj, dict)
        and obj.get("type") == "relationship"
    ]

    print("Phase 3/3 — Importing STIX relationships")

    total_relationships = len(relationships)

    for index, obj in enumerate(relationships, start=1):

        relationship_id = obj.get("id")
        source_id = obj.get("source_ref")
        target_id = obj.get("target_ref")

        if not relationship_id or not source_id or not target_id:
            continue

        connection.execute(
            """
            INSERT OR REPLACE INTO mitre_relationships (
                relationship_stix_id,
                relationship_type,
                source_stix_id,
                target_stix_id,
                description,
                created,
                modified
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                relationship_id,
                obj.get("relationship_type", ""),
                source_id,
                target_id,
                obj.get("description"),
                obj.get("created"),
                obj.get("modified"),
            ),
        )

        relationship_count += 1

        if (
            index == 1
            or index % 100 == 0
            or index == total_relationships
        ):
            show_progress(
                "Relationships",
                index,
                total_relationships,
            )

    # ---------------------------------------------------------
    # COMMIT
    # ---------------------------------------------------------

    connection.commit()

    print()
    print("MITRE import completed successfully.")
    print("Objects imported:", object_count)
    print("Techniques imported:", technique_count)
    print("Relationships imported:", relationship_count)
    print("Database:", DB_PATH)

except Exception as exc:

    if connection is not None:
        connection.rollback()

    print()
    print("MITRE import failed.")
    print("Error type:", type(exc).__name__)
    print("Error:", exc)
    print("Transaction rolled back.")

    raise

finally:

    if connection is not None:
        connection.close()

