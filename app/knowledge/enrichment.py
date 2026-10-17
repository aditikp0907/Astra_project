from pathlib import Path
import sqlite3

DB_PATH = Path(__file__).resolve().parents[2] / "data" / "knowledge" / "astra_knowledge.db"


def enrich_cve(cve_id: str):
    cve_id = cve_id.upper().strip()

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    try:
        vulnerability = conn.execute(
            """
            SELECT
                cve_id,
                description,
                published,
                last_modified,
                cvss_score,
                cvss_version,
                cvss_vector,
                severity,
                source_url
            FROM vulnerabilities
            WHERE cve_id = ?
            """,
            (cve_id,),
        ).fetchone()

        if not vulnerability:
            return None

        cwes = conn.execute(
            """
            SELECT vc.cwe_id
            FROM vulnerability_cwe vc
            WHERE vc.cve_id = ?
            ORDER BY vc.cwe_id
            """,
            (cve_id,),
        ).fetchall()

        epss = conn.execute(
            """
            SELECT
                epss_score,
                percentile,
                fetched_at
            FROM epss
            WHERE cve_id = ?
            """,
            (cve_id,),
        ).fetchone()

        kev = conn.execute(
            """
            SELECT
                vendor_project,
                product,
                vulnerability_name,
                date_added,
                due_date,
                known_ransomware_use,
                notes,
                short_description,
                required_action,
                kev_cwes,
                source_url
            FROM kev
            WHERE cve_id = ?
            """,
            (cve_id,),
        ).fetchone()

        return {
            "cve": dict(vulnerability),
            "cwes": [row["cwe_id"] for row in cwes],
            "epss": dict(epss) if epss else None,
            "kev": dict(kev) if kev else None,
        }

    finally:
        conn.close()


def enrichment_summary(cve_id: str):
    data = enrich_cve(cve_id)

    if not data:
        return None

    cve = data["cve"]
    epss = data["epss"]
    kev = data["kev"]

    return {
        "cve_id": cve["cve_id"],
        "cvss_score": cve["cvss_score"],
        "cvss_version": cve["cvss_version"],
        "severity": cve["severity"],
        "cwes": data["cwes"],
        "epss_score": (
            epss["epss_score"]
            if epss else None
        ),
        "epss_percentile": (
            epss["percentile"]
            if epss else None
        ),
        "kev_listed": kev is not None,
        "known_ransomware_use": (
            kev["known_ransomware_use"]
            if kev else None
        ),
    }
