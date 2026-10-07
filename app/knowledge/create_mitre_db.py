from pathlib import Path
import sqlite3

BASE_DIR = Path(__file__).resolve().parents[2]
DB_PATH = BASE_DIR / "data" / "knowledge" / "mitre.db"

DB_PATH.parent.mkdir(parents=True, exist_ok=True)

connection = None

try:
    connection = sqlite3.connect(DB_PATH)
    connection.execute("PRAGMA foreign_keys = ON")

    connection.executescript("""
        CREATE TABLE IF NOT EXISTS mitre_techniques (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            technique_id TEXT NOT NULL UNIQUE,
            stix_id TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            description TEXT,
            tactic TEXT,
            platforms TEXT,
            is_subtechnique INTEGER NOT NULL DEFAULT 0,
            version TEXT,
            modified TEXT,
            created_at TEXT
        );

        CREATE TABLE IF NOT EXISTS mitre_objects (
            stix_id TEXT PRIMARY KEY,
            object_type TEXT NOT NULL,
            name TEXT,
            description TEXT,
            external_id TEXT,
            created TEXT,
            modified TEXT
        );

        CREATE TABLE IF NOT EXISTS mitre_relationships (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            relationship_stix_id TEXT NOT NULL UNIQUE,
            relationship_type TEXT NOT NULL,
            source_stix_id TEXT NOT NULL,
            target_stix_id TEXT NOT NULL,
            description TEXT,
            created TEXT,
            modified TEXT,
            FOREIGN KEY (source_stix_id)
                REFERENCES mitre_objects(stix_id),
            FOREIGN KEY (target_stix_id)
                REFERENCES mitre_objects(stix_id)
        );

        CREATE INDEX IF NOT EXISTS idx_mitre_technique_id
            ON mitre_techniques(technique_id);

        CREATE INDEX IF NOT EXISTS idx_mitre_object_type
            ON mitre_objects(object_type);

        CREATE INDEX IF NOT EXISTS idx_mitre_external_id
            ON mitre_objects(external_id);

        CREATE INDEX IF NOT EXISTS idx_mitre_relationship_source
            ON mitre_relationships(source_stix_id);

        CREATE INDEX IF NOT EXISTS idx_mitre_relationship_target
            ON mitre_relationships(target_stix_id);
    """)

    connection.commit()

    print("MITRE database schema created successfully.")
    print("Database:", DB_PATH)
    print(
        "Tables:",
        [
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='table' ORDER BY name"
            ).fetchall()
        ],
    )

except sqlite3.Error as exc:
    if connection is not None:
        connection.rollback()

    print("MITRE database schema creation failed.")
    print("SQLite error:", type(exc).__name__)
    raise

finally:
    if connection is not None:
        connection.close()
