from pathlib import Path
import sqlite3

db = str(Path(__file__).resolve().parents[2] / "data" / "knowledge" / "astra_knowledge.db")
c = sqlite3.connect(db)

checks = {
    "Rows": "SELECT COUNT(*) FROM kev",
    "Distinct CVEs": "SELECT COUNT(DISTINCT cve_id) FROM kev",
    "Missing CVE": "SELECT COUNT(*) FROM kev WHERE cve_id IS NULL OR cve_id = ''",
    "Missing vendor": "SELECT COUNT(*) FROM kev WHERE vendor_project IS NULL OR vendor_project = ''",
    "Missing product": "SELECT COUNT(*) FROM kev WHERE product IS NULL OR product = ''",
    "Missing date added": "SELECT COUNT(*) FROM kev WHERE date_added IS NULL OR date_added = ''",
    "Missing due date": "SELECT COUNT(*) FROM kev WHERE due_date IS NULL OR due_date = ''",
    "Missing source": "SELECT COUNT(*) FROM kev WHERE source_url IS NULL OR source_url = ''",
    "Duplicate CVEs": """
        SELECT COUNT(*)
        FROM (
            SELECT cve_id
            FROM kev
            GROUP BY cve_id
            HAVING COUNT(*) > 1
        )
    """
}

print("=" * 55)
print("ASTRA KEV DATABASE VERIFICATION")
print("=" * 55)

for name, query in checks.items():
    print(f"{name}: {c.execute(query).fetchone()[0]}")

print()
print("LATEST KEV RECORDS:")
print("-" * 55)

rows = c.execute("""
    SELECT cve_id, vendor_project, product, date_added, due_date
    FROM kev
    ORDER BY date_added DESC
    LIMIT 5
""").fetchall()

for row in rows:
    print(row)

c.close()

print()
print("=" * 55)
print("Verification complete. PowerShell remains open.")
print("=" * 55)
