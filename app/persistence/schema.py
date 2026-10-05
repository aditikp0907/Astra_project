from app.persistence.database import get_connection


def initialize_database() -> None:
    with get_connection() as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS findings (
                finding_id TEXT PRIMARY KEY,

                title TEXT,
                description TEXT,

                cve_id TEXT,
                cwe_id TEXT,
                cvss_score REAL,
                cvss_vector TEXT,

                asset_id TEXT,
                asset_name TEXT,
                asset_ip TEXT,
                hostname TEXT,
                port INTEGER,
                protocol TEXT,

                asset_criticality TEXT,
                internet_facing INTEGER,
                data_sensitivity TEXT,

                epss_score REAL,
                kev_listed INTEGER,
                cti_available INTEGER,

                confidentiality_impact TEXT,
                integrity_impact TEXT,
                availability_impact TEXT,

                astra_priority TEXT,
                astra_score INTEGER,
                confidence INTEGER,
                assessment_reasons TEXT NOT NULL DEFAULT '[]',

                review_status TEXT NOT NULL DEFAULT 'pending',
                analyst_decision TEXT,
                analyst_notes TEXT,
                reviewed_at TEXT,

                source_name TEXT,
                source_document TEXT,

                extraction_confidence REAL,
                requires_review INTEGER NOT NULL DEFAULT 0,

                raw_fields TEXT NOT NULL DEFAULT '{}',

                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS intelligence_provenance (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                finding_id TEXT NOT NULL,

                source TEXT NOT NULL,
                source_record_id TEXT,
                source_url TEXT,
                source_version TEXT,

                retrieved_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'verified',

                fields TEXT NOT NULL DEFAULT '[]',
                metadata TEXT NOT NULL DEFAULT '{}',

                FOREIGN KEY (finding_id)
                    REFERENCES findings(finding_id)
                    ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS finding_correlations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                finding_id TEXT NOT NULL,
                related_finding_id TEXT NOT NULL,

                correlation_score REAL NOT NULL,
                correlation_type TEXT NOT NULL,

                review_required INTEGER NOT NULL DEFAULT 1,
                analyst_decision TEXT,
                analyst_notes TEXT,
                reviewed_at TEXT,

                created_at TEXT NOT NULL,

                FOREIGN KEY (finding_id)
                    REFERENCES findings(finding_id)
                    ON DELETE CASCADE,

                FOREIGN KEY (related_finding_id)
                    REFERENCES findings(finding_id)
                    ON DELETE CASCADE,

                UNIQUE(finding_id, related_finding_id)
            );

            CREATE INDEX IF NOT EXISTS idx_correlation_finding
                ON finding_correlations(finding_id);

            CREATE INDEX IF NOT EXISTS idx_correlation_related
                ON finding_correlations(related_finding_id);

            CREATE INDEX IF NOT EXISTS idx_correlation_score
                ON finding_correlations(correlation_score);

            CREATE INDEX IF NOT EXISTS idx_findings_cve
                ON findings(cve_id);

            CREATE INDEX IF NOT EXISTS idx_findings_priority
                ON findings(astra_priority);

            CREATE INDEX IF NOT EXISTS idx_findings_asset
                ON findings(asset_name);

            CREATE INDEX IF NOT EXISTS idx_provenance_finding
                ON intelligence_provenance(finding_id);

            CREATE INDEX IF NOT EXISTS idx_provenance_source
                ON intelligence_provenance(source);
            """
        )
