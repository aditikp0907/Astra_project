import json
import sqlite3
import time
import urllib.parse
import urllib.request
from pathlib import Path

DB_PATH = Path(__file__).resolve().parents[2] / "data" / "knowledge" / "astra_knowledge.db"

BASE_URL = "https://api.first.org/data/v1/epss"
PAGE_SIZE = 10000


def fetch_page(offset):
    params = {
        "offset": offset,
        "limit": PAGE_SIZE,
        "envelope": "true",
    }

    url = BASE_URL + "?" + urllib.parse.urlencode(params)

    request = urllib.request.Request(
        url,
        headers={"User-Agent": "ASTRA-Vulnerability-Research/1.0"},
    )

    with urllib.request.urlopen(request, timeout=120) as response:  # nosec B310
        return json.loads(response.read().decode("utf-8"))


def progress(current, total, start_time):
    elapsed = max(time.time() - start_time, 0.001)
    speed = current / elapsed
    remaining = max(total - current, 0)
    eta = remaining / speed if speed else 0

    width = 30
    filled = int(width * current / total) if total else 0
    bar = "=" * filled + "-" * (width - filled)

    print(
        f"\rEPSS [{bar}] "
        f"{current / total * 100:6.2f}% "
        f"{current:,}/{total:,} | "
        f"{speed:,.0f}/s | ETA "
        f"{int(eta // 60):02d}:{int(eta % 60):02d}",
        end="",
        flush=True,
    )


def main():
    start_time = time.time()
    total_received = 0
    total_written = 0
    offset = 0
    conn = None

    print("ASTRA EPSS FULL IMPORTER")
    print("=" * 65)
    print(f"Database : {DB_PATH}")
    print("Source   : FIRST EPSS API")
    print(f"Page size: {PAGE_SIZE:,}")
    print()

    try:
        first_page = fetch_page(0)

        total_records = int(first_page.get("total", 0))

        if total_records == 0:
            raise RuntimeError(
                "FIRST EPSS API returned total=0."
            )

        print(f"Total EPSS records: {total_records:,}")
        print("Fetching complete dataset...")
        print()

        conn = sqlite3.connect(DB_PATH)

        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA temp_store=MEMORY")

        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_epss_cve
            ON epss(cve_id)
            """
        )

        conn.execute("BEGIN")

        while offset < total_records:

            if offset == 0:
                payload = first_page
            else:
                payload = fetch_page(offset)

            data = payload.get("data", [])

            if not data:
                raise RuntimeError(
                    f"API returned no records at offset {offset:,}."
                )

            rows = []

            fetched_at = time.strftime(
                "%Y-%m-%dT%H:%M:%SZ",
                time.gmtime(),
            )

            for item in data:
                cve_id = item.get("cve")
                epss = item.get("epss")
                percentile = item.get("percentile")

                if not cve_id or epss is None:
                    continue

                rows.append(
                    (
                        cve_id.upper(),
                        float(epss),
                        float(percentile)
                        if percentile is not None
                        else None,
                        fetched_at,
                    )
                )

            if rows:
                conn.executemany(
                    """
                    INSERT INTO epss
                        (cve_id, epss_score, percentile, fetched_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(cve_id)
                    DO UPDATE SET
                        epss_score = excluded.epss_score,
                        percentile = excluded.percentile,
                        fetched_at = excluded.fetched_at
                    """,
                    rows,
                )

                total_written += len(rows)

            total_received += len(data)
            offset += len(data)

            progress(
                min(total_received, total_records),
                total_records,
                start_time,
            )

        conn.commit()

        elapsed = time.time() - start_time

        print()
        print()
        print("=" * 65)
        print("EPSS FULL IMPORT COMPLETED")
        print(f"Records expected : {total_records:,}")
        print(f"Records received : {total_received:,}")
        print(f"Records written  : {total_written:,}")
        print(f"Time             : {elapsed:.2f} seconds")
        print("=" * 65)
        print("PowerShell terminal remains open.")

    except KeyboardInterrupt:
        print()
        print()
        print("EPSS import interrupted by user.")

        if conn:
            conn.rollback()

        print("Transaction rolled back.")
        print("PowerShell terminal remains open.")

    except Exception as exc:
        print()
        print()
        print("EPSS IMPORT FAILED")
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
