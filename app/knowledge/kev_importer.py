import json
import sqlite3
import time
import urllib.request
from pathlib import Path

DB_PATH = Path(__file__).resolve().parents[2] / "data" / "knowledge" / "astra_knowledge.db"

KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)


def main():
    start_time = time.time()
    conn = None

    print("ASTRA CISA KEV IMPORTER")
    print("=" * 65)
    print(f"Database : {DB_PATH}")
    print("Source   : CISA Known Exploited Vulnerabilities")
    print()
    print("Downloading CISA KEV catalog...")
    print()

    try:
        request = urllib.request.Request(
            KEV_URL,
            headers={
                "User-Agent": "ASTRA-Vulnerability-Research/1.0"
            },
        )

        with urllib.request.urlopen(request, timeout=120) as response:  # nosec B310
            payload = json.loads(
                response.read().decode("utf-8")
            )

        vulnerabilities = payload.get(
            "vulnerabilities",
            []
        )

        total = len(vulnerabilities)

        if total == 0:
            raise RuntimeError(
                "CISA KEV catalog returned no vulnerabilities."
            )

        print(f"KEV records received: {total:,}")
        print()

        conn = sqlite3.connect(DB_PATH)

        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA temp_store=MEMORY")

        conn.execute("BEGIN")

        rows = []

        for index, item in enumerate(
            vulnerabilities, 1
        ):
            cve_id = item.get("cveID")

            if not cve_id:
                continue

            rows.append(
                (
                    cve_id.upper(),
                    item.get("vendorProject"),
                    item.get("product"),
                    item.get("vulnerabilityName"),
                    item.get("dateAdded"),
                    item.get("dueDate"),
                    item.get(
                        "knownRansomwareCampaignUse"
                    ),
                    item.get("notes"),
                    item.get("shortDescription"),
                    item.get("requiredAction"),
                    item.get("cwes"),
                    KEV_URL,
                )
            )

            if index % 100 == 0 or index == total:
                elapsed = max(
                    time.time() - start_time,
                    0.001,
                )

                speed = index / elapsed
                remaining = total - index
                eta = (
                    remaining / speed
                    if speed > 0
                    else 0
                )

                width = 30
                filled = int(
                    width * index / total
                )

                bar = (
                    "=" * filled
                    + "-" * (width - filled)
                )

                print(
                    f"\rKEV [{bar}] "
                    f"{index / total * 100:6.2f}% "
                    f"{index:,}/{total:,} | "
                    f"{speed:,.0f}/s | ETA "
                    f"{int(eta // 60):02d}:"
                    f"{int(eta % 60):02d}",
                    end="",
                    flush=True,
                )

        print()
        print()
        print("Writing KEV records...")

        conn.executemany(
            """
            INSERT INTO kev
            (
                cve_id,
                vendor_project,
                product,
                vulnerability_name,
                date_added,
                due_date,
                known_ransomware_use,
                notes,
                source_url
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cve_id)
            DO UPDATE SET
                vendor_project =
                    excluded.vendor_project,
                product =
                    excluded.product,
                vulnerability_name =
                    excluded.vulnerability_name,
                date_added =
                    excluded.date_added,
                due_date =
                    excluded.due_date,
                known_ransomware_use =
                    excluded.known_ransomware_use,
                notes =
                    excluded.notes,
                source_url =
                    excluded.source_url
            """,
            [
                row[:8] + (row[11],)
                for row in rows
            ],
        )

        conn.commit()

        elapsed = time.time() - start_time

        print()
        print("=" * 65)
        print("CISA KEV IMPORT COMPLETED")
        print(f"Records received : {total:,}")
        print(f"Records written  : {len(rows):,}")
        print(f"Time             : {elapsed:.2f} seconds")
        print("=" * 65)
        print("PowerShell terminal remains open.")

    except KeyboardInterrupt:
        print()
        print()
        print("KEV import interrupted by user.")

        if conn:
            conn.rollback()

        print("Transaction rolled back.")
        print("PowerShell terminal remains open.")

    except Exception as exc:
        print()
        print()
        print("KEV IMPORT FAILED")
        print(f"Error: {exc}")

        if conn:
            conn.rollback()

        print("Transaction rolled back.")
        print("PowerShell terminal remains open.")

    finally:
        if conn:
            conn.close()


if __name__ == "__main__":
    main()
