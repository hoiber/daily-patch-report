-- Mirrors lib/db/src/schema/index.ts (Drizzle schema). Applied idempotently via
-- sqlx::migrate! on startup when DATABASE_URL is configured.

CREATE TABLE IF NOT EXISTS cve_snapshots (
    cve_id TEXT PRIMARY KEY,
    description TEXT NOT NULL,
    published_date TIMESTAMPTZ NOT NULL,
    last_modified_date TIMESTAMPTZ NOT NULL,
    severity TEXT,
    cvss_score REAL,
    cvss_vector TEXT,
    has_known_patch BOOLEAN NOT NULL,
    is_known_exploited BOOLEAN NOT NULL,
    vendor TEXT,
    device_type TEXT NOT NULL,
    platforms JSONB NOT NULL,
    affected_products JSONB NOT NULL,
    patch_urls JSONB NOT NULL,
    cwe_ids JSONB NOT NULL,
    reference_urls JSONB NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS cve_changes (
    id SERIAL PRIMARY KEY,
    cve_id TEXT NOT NULL REFERENCES cve_snapshots(cve_id),
    changed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    field TEXT NOT NULL,
    old_value TEXT,
    new_value TEXT
);

CREATE INDEX IF NOT EXISTS cve_changes_cve_id_idx ON cve_changes(cve_id);
CREATE INDEX IF NOT EXISTS cve_changes_changed_at_idx ON cve_changes(changed_at);

CREATE TABLE IF NOT EXISTS apple_releases (
    platform TEXT NOT NULL,
    version TEXT NOT NULL,
    update_name TEXT,
    release_date TEXT NOT NULL,
    cve_count INTEGER NOT NULL,
    security_info_url TEXT,
    actively_exploited BOOLEAN NOT NULL,
    cves JSONB NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (platform, version)
);

CREATE INDEX IF NOT EXISTS apple_releases_platform_idx ON apple_releases(platform);
