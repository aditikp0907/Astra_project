from pathlib import Path
import sqlite3

DB_PATH = Path(__file__).resolve().parents[2] / "data" / "knowledge" / "astra_knowledge.db"


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def get_cve(cve_id: str):
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM vulnerabilities WHERE cve_id = ?",
            (cve_id.upper(),),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def search_product(product: str, version: str | None = None):
    conn = get_connection()
    try:
        if version:
            rows = conn.execute(
                """
                SELECT cve_id, cpe_uri, vendor, product,
                       version_start, version_end
                FROM affected_products
                WHERE LOWER(product) LIKE ?
                  AND (version_start IS NULL OR version_start = ?)
                LIMIT 100
                """,
                (f"%{product.lower()}%", version),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT cve_id, cpe_uri, vendor, product,
                       version_start, version_end
                FROM affected_products
                WHERE LOWER(product) LIKE ?
                LIMIT 100
                """,
                (f"%{product.lower()}%",),
            ).fetchall()

        return [dict(row) for row in rows]
    finally:
        conn.close()


def search_cwe(cwe_id: str):
    conn = get_connection()
    try:
        rows = conn.execute(
            """
            SELECT vc.cve_id, vc.cwe_id,
                   v.description, v.cvss_score, v.severity
            FROM vulnerability_cwe vc
            JOIN vulnerabilities v ON v.cve_id = vc.cve_id
            WHERE vc.cwe_id = ?
            LIMIT 100
            """,
            (cwe_id.upper(),),
        ).fetchall()

        return [dict(row) for row in rows]
    finally:
        conn.close()


def get_epss(cve_id: str):
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM epss WHERE cve_id = ?",
            (cve_id.upper(),),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_kev(cve_id: str):
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM kev WHERE cve_id = ?",
            (cve_id.upper(),),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()
