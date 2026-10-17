import json
import shutil
import sqlite3
import sys
import time
import zipfile
from pathlib import Path

DB_PATH = Path(__file__).resolve().parents[2] / "data" / "knowledge" / "astra_knowledge.db"
DOWNLOAD_DIR = Path(__file__).resolve().parents[2] / "data" / "knowledge" / "nvd_feeds"
BASE_URL = "https://nvd.nist.gov/feeds/json/cve/2.0"
YEAR = 2026
BATCH_SIZE = 1000
BAR_WIDTH = 30


def show_progress(current, total, start):
    elapsed = max(time.time() - start, 0.001)
    rate = current / elapsed
    percent = current / total if total else 0
    filled = int(BAR_WIDTH * percent)
    bar = "=" * filled + "." * (BAR_WIDTH - filled)
    eta = (total - current) / rate if rate else 0

    sys.stdout.write(
        f"\rNVD {YEAR} [{bar}] "
        f"{percent * 100:6.2f}% "
        f"{current:,}/{total:,} "
        f"| {rate:,.0f}/s "
        f"| ETA {int(eta // 60):02d}:{int(eta % 60):02d}"
    )
    sys.stdout.flush()


def download_year(year):
    DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
    zip_path = DOWNLOAD_DIR / f"nvdcve-2.0-{year}.json.zip"

    if zip_path.exists():
        print(f"Already downloaded: {year}")
        return zip_path

    import urllib.request

    print(f"Downloading NVD {year} feed...")
    try:
        urllib.request.urlretrieve(  # nosec B310
            f"{BASE_URL}/nvdcve-2.0-{year}.json.zip",
            zip_path
        )
    except Exception:
        if zip_path.exists():
            zip_path.unlink()
        raise

    print(f"Downloaded: {zip_path}")
    return zip_path


def parse_cpe(match):
    cpe = match.get("criteria")
    if not cpe:
        return None

    parts = cpe.split(":")

    return (
        cpe,
        parts[3] if len(parts) > 3 else None,
        parts[4] if len(parts) > 4 else None,
        parts[5] if len(parts) > 5 else None,
        match.get("versionStartIncluding"),
        match.get("versionStartExcluding"),
        match.get("versionEndIncluding"),
        match.get("versionEndExcluding"),
    )


def import_feed(zip_path):
    backup = DB_PATH.with_name(
        "astra_knowledge_before_fast_import.db"
    )

    print()
    print("=" * 70)
    print("ASTRA FAST NVD IMPORT")
    print("=" * 70)

    if DB_PATH.exists() and not backup.exists():
        shutil.copy2(DB_PATH, backup)
        print("Safety backup created.")

    print("Reading NVD feed...")

    with zipfile.ZipFile(zip_path, "r") as z:
        json_name = next(
            x for x in z.namelist()
            if x.endswith(".json")
        )

        with z.open(json_name) as f:
            data = json.load(f)

    records = data.get("vulnerabilities", [])
    total = len(records)

    print(f"Records in feed: {total:,}")
    print()

    conn = sqlite3.connect(DB_PATH, timeout=120)

    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA cache_size=-100000")

        conn.execute("BEGIN")

        # Rebuild these from the authoritative NVD feed.
        conn.execute("DELETE FROM affected_products")

        cve_rows = []
        cpe_rows = []
        cwe_rows = []
        link_rows = []

        start = time.time()

        for number, item in enumerate(records, 1):
            cve = item.get("cve", {})
            cve_id = cve.get("id")

            if not cve_id:
                continue

            description = ""
            for d in cve.get("descriptions", []):
                if d.get("lang") == "en":
                    description = d.get("value", "")
                    break

            metrics = cve.get("metrics", {})
            cvss_score = None
            cvss_version = None
            cvss_vector = None
            severity = None

            for key, version in (
                ("cvssMetricV40", "4.0"),
                ("cvssMetricV31", "3.1"),
                ("cvssMetricV30", "3.0"),
                ("cvssMetricV2", "2.0"),
            ):
                entries = metrics.get(key, [])
                if not entries:
                    continue

                metric = entries[0]
                cvss = metric.get("cvssData", {})
                score = cvss.get("baseScore")

                if score is not None:
                    cvss_score = score
                    cvss_version = version
                    cvss_vector = cvss.get("vectorString")
                    severity = (
                        cvss.get("baseSeverity")
                        or metric.get("baseSeverity")
                    )
                    break

            cve_rows.append((
                cve_id,
                description,
                cve.get("published"),
                cve.get("lastModified"),
                cvss_score,
                cvss_version,
                cvss_vector,
                severity,
                f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            ))

            for configuration in cve.get("configurations", []):
                for node in configuration.get("nodes", []):
                    for match in node.get("cpeMatch", []):
                        if not match.get("vulnerable", False):
                            continue

                        parsed = parse_cpe(match)
                        if not parsed:
                            continue

                        (
                            cpe,
                            vendor,
                            product,
                            version,
                            start_inc,
                            start_exc,
                            end_inc,
                            end_exc,
                        ) = parsed

                        cpe_rows.append((
                            cve_id,
                            cpe,
                            vendor,
                            product,
                            version,
                            None,
                            start_inc,
                            start_exc,
                            end_inc,
                            end_exc,
                        ))

            for weakness in cve.get("weaknesses", []):
                for d in weakness.get("description", []):
                    cwe_id = d.get("value")

                    if cwe_id and cwe_id.upper().startswith("CWE-"):
                        cwe_rows.append((
                            cwe_id,
                            cwe_id,
                            None,
                        ))
                        link_rows.append((
                            cve_id,
                            cwe_id,
                        ))

            if number % BATCH_SIZE == 0:
                show_progress(number, total, start)

        show_progress(total, total, start)
        print()
        print()
        print("Writing CVE records...")

        conn.executemany(
            """
            INSERT INTO vulnerabilities
            (cve_id, description, published, last_modified,
             cvss_score, cvss_version, cvss_vector, severity, source_url)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                description=excluded.description,
                published=excluded.published,
                last_modified=excluded.last_modified,
                cvss_score=excluded.cvss_score,
                cvss_version=excluded.cvss_version,
                cvss_vector=excluded.cvss_vector,
                severity=excluded.severity,
                source_url=excluded.source_url
            """,
            cve_rows
        )

        print(f"Writing {len(cpe_rows):,} CPE mappings...")

        conn.executemany(
            """
            INSERT INTO affected_products
            (cve_id, cpe_uri, vendor, product, version_start,
             version_end, version_start_including,
             version_start_excluding, version_end_including,
             version_end_excluding)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            cpe_rows
        )

        print(f"Writing {len(cwe_rows):,} CWE records...")

        conn.executemany(
            """
            INSERT OR IGNORE INTO weaknesses
            (cwe_id, name, description)
            VALUES (?, ?, ?)
            """,
            cwe_rows
        )

        print(f"Writing {len(link_rows):,} CWE links...")

        conn.executemany(
            """
            INSERT OR IGNORE INTO vulnerability_cwe
            (cve_id, cwe_id)
            VALUES (?, ?)
            """,
            link_rows
        )

        print()
        print("Committing...")
        conn.commit()

        elapsed = time.time() - start

        print()
        print("=" * 70)
        print("NVD IMPORT COMPLETED")
        print("=" * 70)
        print(f"CVEs              : {len(cve_rows):,}")
        print(f"CPE mappings      : {len(cpe_rows):,}")
        print(f"CWE links         : {len(link_rows):,}")
        print(f"Time              : {elapsed / 60:.2f} minutes")
        print("=" * 70)

    except KeyboardInterrupt:
        print()
        print("IMPORT INTERRUPTED")
        print("Rolling back...")
        conn.rollback()
        print("Rollback completed. Database preserved.")

    except Exception as e:
        print()
        print("=" * 70)
        print("IMPORT ERROR")
        print("=" * 70)
        print(type(e).__name__, ":", e)
        print("Rolling back...")
        conn.rollback()
        print("Rollback completed.")
        print(f"Backup available at: {backup}")

    finally:
        conn.close()
        print()
        print("Importer finished. PowerShell terminal remains open.")


def main():
    try:
        zip_path = download_year(YEAR)
        import_feed(zip_path)

    except KeyboardInterrupt:
        print()
        print("Cancelled by user. Terminal remains open.")

    except Exception as e:
        print()
        print("Fatal error:", type(e).__name__, e)
        print("Terminal remains open.")

    finally:
        print("ASTRA NVD importer process ended.")


if __name__ == "__main__":
    main()
