from pathlib import Path
import sqlite3

db = str(Path(__file__).resolve().parents[2] / "data" / "knowledge" / "astra_knowledge.db")

conn = sqlite3.connect(db)

columns = {
    "short_description": "TEXT",
    "required_action": "TEXT",
    "kev_cwes": "TEXT"
}

for column, data_type in columns.items():
    try:
        conn.execute(
            f"ALTER TABLE kev ADD COLUMN {column} {data_type}"
        )
        print(f"Added column: {column}")
    except sqlite3.OperationalError as exc:
        if "duplicate column name" in str(exc).lower():
            print(f"Already exists: {column}")
        else:
            raise

conn.commit()
conn.close()

print()
print("KEV schema upgrade complete.")
print("PowerShell terminal remains open.")
