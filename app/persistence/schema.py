from app.persistence.database import get_connection


def initialize_database() -> None:
    with get_connection() as connection:
        # Upgrade an existing table first so later statements can rely on
        # the current columns.
        _upgrade_findings_table(connection)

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
                exploited_in_wild INTEGER,
                cti_available INTEGER,
                attack_technique TEXT,

                confidentiality_impact TEXT,
                integrity_impact TEXT,
                availability_impact TEXT,

                astra_priority TEXT,
                astra_score INTEGER,
                confidence INTEGER,
                assessment_reasons TEXT NOT NULL DEFAULT '[]',
                assessment_factors TEXT NOT NULL DEFAULT '[]',
                model_version TEXT,

                review_status TEXT NOT NULL DEFAULT 'pending',
                analyst_decision TEXT,
                analyst_priority TEXT,
                analyst_notes TEXT,
                reviewed_at TEXT,

                status TEXT NOT NULL DEFAULT 'open',
                status_updated_at TEXT,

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

            CREATE TABLE IF NOT EXISTS attack_paths (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                finding_id TEXT NOT NULL,
                path_name TEXT NOT NULL,
                source_asset TEXT,
                target_asset TEXT,
                attack_stage TEXT,
                technique_id TEXT,
                technique_name TEXT,
                relationship TEXT,
                evidence TEXT,
                confidence INTEGER,

                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,

                FOREIGN KEY (finding_id)
                    REFERENCES findings(finding_id)
                    ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS remediation_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                finding_id TEXT NOT NULL,
                action_title TEXT NOT NULL,
                action_description TEXT,
                remediation_type TEXT,
                owner TEXT,
                status TEXT NOT NULL DEFAULT 'open',
                priority TEXT,
                notes TEXT,

                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                completed_at TEXT,

                FOREIGN KEY (finding_id)
                    REFERENCES findings(finding_id)
                    ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS finding_sla (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                finding_id TEXT NOT NULL UNIQUE,
                priority TEXT NOT NULL,
                sla_days INTEGER NOT NULL,
                due_date TEXT,
                status TEXT NOT NULL DEFAULT 'open',
                completed_at TEXT,
                overdue INTEGER NOT NULL DEFAULT 0,

                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,

                FOREIGN KEY (finding_id)
                    REFERENCES findings(finding_id)
                    ON DELETE CASCADE
            );

            -- Analyst-curated context for an asset. It applies to every
            -- finding on that asset, so context is entered once, not per
            -- finding. NULL means unknown, never "safe".
            CREATE TABLE IF NOT EXISTS assets (
                asset_key TEXT PRIMARY KEY,
                asset_name TEXT,
                asset_ip TEXT,
                internet_facing INTEGER,
                criticality TEXT,
                data_sensitivity TEXT,
                owner TEXT,
                notes TEXT,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_attack_paths_finding
                ON attack_paths(finding_id);

            CREATE INDEX IF NOT EXISTS idx_remediation_finding
                ON remediation_actions(finding_id);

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

            CREATE INDEX IF NOT EXISTS idx_findings_status
                ON findings(status);

            CREATE INDEX IF NOT EXISTS idx_provenance_finding
                ON intelligence_provenance(finding_id);

            CREATE INDEX IF NOT EXISTS idx_provenance_source
                ON intelligence_provenance(source);
            """
        )

        _upgrade_findings_table(connection)


# Columns added to `findings` after the first release of the schema.
FINDINGS_ADDED_COLUMNS = {
    "attack_technique": "TEXT",
    "assessment_factors": "TEXT NOT NULL DEFAULT '[]'",
    "model_version": "TEXT",
    "exploited_in_wild": "INTEGER",
    "analyst_priority": "TEXT",
    "status": "TEXT NOT NULL DEFAULT 'open'",
    "status_updated_at": "TEXT",
}


def _upgrade_findings_table(connection) -> None:
    """Add any missing columns to an existing findings table."""
    finding_columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(findings)")
    }

    if not finding_columns:
        return

    for column, definition in FINDINGS_ADDED_COLUMNS.items():
        if column not in finding_columns:
            connection.execute(
                f"ALTER TABLE findings ADD COLUMN {column} {definition}"
            )
