from pathlib import Path
import sqlite3

DB = str(Path(__file__).resolve().parents[2] / "data" / "knowledge" / "astra_knowledge.db")

conn = sqlite3.connect(DB)

checks = [
    ("Rows", "SELECT COUNT(*) FROM kev"),
    (
        "Missing descriptions",
        "SELECT COUNT(*) FROM kev WHERE short_description IS NULL OR short_description = ''"
    ),
    (
        "Missing required actions",
        "SELECT COUNT(*) FROM kev WHERE required_action IS NULL OR required_action = ''"
    ),
    (
        "Missing KEV CWEs",
        "SELECT COUNT(*) FROM kev WHERE kev_cwes IS NULL OR kev_cwes = ''"
    ),
]

print("=" * 60)
print("ASTRA KEV DETAIL VERIFICATION")
print("=" * 60)

for name, query in checks:
    value = conn.execute(query).fetchone()[0]
    print(f"{name}: {value}")

print()
print("RANSOMWARE USE:")
print("-" * 60)

for row in conn.execute("""
    SELECT known_ransomware_use, COUNT(*)
    FROM kev
    GROUP BY known_ransomware_use
    ORDER BY COUNT(*) DESC
"""):
    print(row)

print()
print("SAMPLE ENRICHED RECORD:")
print("-" * 60)

row = conn.execute("""
    SELECT
        cve_id,
        vendor_project,
        product,
        short_description,
        required_action,
        kev_cwes,
        known_ransomware_use
    FROM kev
    ORDER BY date_added DESC
    LIMIT 1
""").fetchone()

print("CVE:", row[0])
print("Vendor:", row[1])
print("Product:", row[2])
print("Description:", row[3])
print("Required action:", row[4])
print("KEV CWEs:", row[5])
print("Ransomware use:", row[6])

conn.close()

print()
print("=" * 60)
print("Verification complete.")
print("PowerShell terminal remains open.")
print("=" * 60)
