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
    start = time.time()
    conn = None

    print("ASTRA CISA KEV DETAIL REFRESH")
    print("=" * 65)
    print("Downloading current CISA KEV catalog...")
    print()

    try:
        request = urllib.request.Request(
            KEV_URL,
            headers={
                "User-Agent": "ASTRA-Vulnerability-Research/1.0"
            },
        )

        with urllib.request.urlopen(  # nosec B310
            request,
            timeout=120
        ) as response:
            payload = json.loads(
                response.read().decode("utf-8")
            )

        records = payload.get("vulnerabilities", [])

        if not records:
            raise RuntimeError(
                "CISA KEV catalog returned no records."
            )

        total = len(records)

        print(f"Records received: {total:,}")
        print()

        conn = sqlite3.connect(DB_PATH)

        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA temp_store=MEMORY")

        conn.execute("BEGIN")

        rows_updated = 0
        rows_not_found = 0

        for index, item in enumerate(records, 1):

            cve_id = item.get("cveID")

            if not cve_id:
                continue

            kev_cwes = item.get("cwes")

            if isinstance(kev_cwes, list):
                kev_cwes = json.dumps(
                    kev_cwes,
                    ensure_ascii=False
                )
            elif kev_cwes is not None:
                kev_cwes = str(kev_cwes)

            ransomware = item.get(
                "knownRansomwareCampaignUse"
            )

            cursor = conn.execute(
                """
                UPDATE kev
                SET
                    short_description = ?,
                    required_action = ?,
                    kev_cwes = ?,
                    known_ransomware_use = ?
                WHERE cve_id = ?
                """,
                (
                    item.get("shortDescription"),
                    item.get("requiredAction"),
                    kev_cwes,
                    ransomware,
                    cve_id.upper(),
                ),
            )

            if cursor.rowcount == 1:
                rows_updated += 1
            else:
                rows_not_found += 1

            if index % 50 == 0 or index == total:

                elapsed = max(
                    time.time() - start,
                    0.001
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
                    f"\rKEV DETAIL "
                    f"[{bar}] "
                    f"{index / total * 100:6.2f}% "
                    f"{index:,}/{total:,} | "
                    f"{speed:,.0f}/s | ETA "
                    f"{int(eta // 60):02d}:"
                    f"{int(eta % 60):02d}",
                    end="",
                    flush=True,
                )

        conn.commit()

        elapsed = time.time() - start

        print()
        print()
        print("=" * 65)
        print("CISA KEV DETAIL REFRESH COMPLETED")
        print(f"Records received : {total:,}")
        print(f"Rows updated     : {rows_updated:,}")
        print(f"Rows not found   : {rows_not_found:,}")
        print(f"Time             : {elapsed:.2f} seconds")
        print("=" * 65)
        print("PowerShell terminal remains open.")

    except KeyboardInterrupt:
        print()
        print()
        print("KEV detail refresh interrupted.")

        if conn:
            conn.rollback()

        print("Transaction rolled back.")
        print("PowerShell terminal remains open.")

    except Exception as exc:
        print()
        print()
        print("KEV DETAIL REFRESH FAILED")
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
