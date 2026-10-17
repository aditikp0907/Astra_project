import json
import sqlite3
from pathlib import Path
from urllib.request import urlopen


DB_PATH = Path(__file__).resolve().parents[2] / "data" / "knowledge" / "astra_knowledge.db"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def import_cve(cve: dict, conn: sqlite3.Connection):
    cve_data = cve.get("cve", cve)

    cve_id = cve_data.get("id")
    if not cve_id:
        return False

    descriptions = cve_data.get("descriptions", [])
    description = next(
        (
            item.get("value")
            for item in descriptions
            if item.get("lang") == "en"
        ),
        None,
    )

    metrics = cve_data.get("metrics", {})

    cvss_score = None
    cvss_version = None
    cvss_vector = None
    severity = None

    for metric_name in ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
        metrics_list = metrics.get(metric_name, [])

        if not metrics_list:
            continue

        metric = metrics_list[0]
        cvss_data = metric.get("cvssData", {})

        cvss_score = cvss_data.get("baseScore")
        cvss_version = cvss_data.get("version")
        cvss_vector = cvss_data.get("vectorString")
        severity = cvss_data.get("baseSeverity") or metric.get("baseSeverity")

        if cvss_score is not None:
            break

    source_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"

    conn.execute(
        """
        INSERT INTO vulnerabilities (
            cve_id,
            description,
            published,
            last_modified,
            cvss_score,
            cvss_version,
            cvss_vector,
            severity,
            source_url
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(cve_id) DO UPDATE SET
            description = excluded.description,
            published = excluded.published,
            last_modified = excluded.last_modified,
            cvss_score = excluded.cvss_score,
            cvss_version = excluded.cvss_version,
            cvss_vector = excluded.cvss_vector,
            severity = excluded.severity,
            source_url = excluded.source_url
        """,
        (
            cve_id,
            description,
            cve_data.get("published"),
            cve_data.get("lastModified"),
            cvss_score,
            cvss_version,
            cvss_vector,
            severity,
            source_url,
        ),
    )

    weaknesses = cve_data.get("weaknesses", [])

    for weakness in weaknesses:
        for description_item in weakness.get("description", []):
            value = description_item.get("value", "")

            for cwe_id in value.split(","):
                cwe_id = cwe_id.strip()

                if not cwe_id.startswith("CWE-"):
                    continue

                conn.execute(
                    """
                    INSERT OR IGNORE INTO weaknesses (
                        cwe_id,
                        name,
                        description
                    )
                    VALUES (?, ?, ?)
                    """,
                    (cwe_id, cwe_id, None),
                )

                conn.execute(
                    """
                    INSERT OR IGNORE INTO vulnerability_cwe (
                        cve_id,
                        cwe_id
                    )
                    VALUES (?, ?)
                    """,
                    (cve_id, cwe_id),
                )

    return True


def main():
    print("Downloading a small NVD test batch...")

    params = "?startIndex=0&resultsPerPage=20"

    with urlopen(NVD_URL + params, timeout=60) as response:  # nosec B310
        data = json.load(response)

    vulnerabilities = data.get("vulnerabilities", [])

    conn = sqlite3.connect(DB_PATH)

    imported = 0

    for item in vulnerabilities:
        if import_cve(item, conn):
            imported += 1

    conn.commit()
    conn.close()

    print(f"NVD records received: {len(vulnerabilities)}")
    print(f"CVE records imported: {imported}")


if __name__ == "__main__":
    main()
