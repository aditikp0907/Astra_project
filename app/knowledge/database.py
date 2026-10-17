import sqlite3
from pathlib import Path


DB_PATH = Path(__file__).resolve().parents[2] / "data" / "knowledge" / "astra_knowledge.db"


def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(DB_PATH)


def initialize_database():
    conn = get_connection()

    conn.executescript("""
    CREATE TABLE IF NOT EXISTS vulnerabilities (
        cve_id TEXT PRIMARY KEY,
        description TEXT,
        published TEXT,
        last_modified TEXT,
        cvss_score REAL,
        cvss_version TEXT,
        cvss_vector TEXT,
        severity TEXT,
        source_url TEXT
    );

    CREATE TABLE IF NOT EXISTS weaknesses (
        cwe_id TEXT PRIMARY KEY,
        name TEXT,
        description TEXT
    );

    CREATE TABLE IF NOT EXISTS vulnerability_cwe (
        cve_id TEXT NOT NULL,
        cwe_id TEXT NOT NULL,
        PRIMARY KEY (cve_id, cwe_id),
        FOREIGN KEY (cve_id) REFERENCES vulnerabilities(cve_id),
        FOREIGN KEY (cwe_id) REFERENCES weaknesses(cwe_id)
    );

    CREATE TABLE IF NOT EXISTS affected_products (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        cve_id TEXT NOT NULL,
        cpe_uri TEXT,
        vendor TEXT,
        product TEXT,
        version_start TEXT,
        version_end TEXT,
        FOREIGN KEY (cve_id) REFERENCES vulnerabilities(cve_id)
    );

    CREATE TABLE IF NOT EXISTS epss (
        cve_id TEXT PRIMARY KEY,
        epss_score REAL,
        percentile REAL,
        fetched_at TEXT
    );

    CREATE TABLE IF NOT EXISTS kev (
        cve_id TEXT PRIMARY KEY,
        vendor_project TEXT,
        product TEXT,
        vulnerability_name TEXT,
        date_added TEXT,
        due_date TEXT,
        known_ransomware_use TEXT,
        notes TEXT,
        source_url TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_vulnerabilities_product
        ON affected_products(product);

    CREATE INDEX IF NOT EXISTS idx_vulnerabilities_vendor
        ON affected_products(vendor);

    CREATE INDEX IF NOT EXISTS idx_vulnerability_cwe_cve
        ON vulnerability_cwe(cve_id);

    CREATE INDEX IF NOT EXISTS idx_epss_score
        ON epss(epss_score);
    """)

    conn.commit()
    conn.close()


if __name__ == "__main__":
    initialize_database()
    print(f"ASTRA knowledge database initialized: {DB_PATH}")
