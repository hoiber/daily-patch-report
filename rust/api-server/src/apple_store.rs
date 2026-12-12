//! Postgres persistence for Apple release history. Ported from
//! artifacts/api-server/src/lib/apple-store.ts. Degrades to no-ops / empty when Postgres
//! isn't configured (see db.rs).

use std::collections::HashMap;

use crate::apple_patches::{AppleCve, AppleRelease, AppleReleaseHistoryEntry};
use crate::db;
use crate::metrics;

#[derive(sqlx::FromRow)]
struct AppleReleaseRow {
    platform: String,
    version: String,
    update_name: Option<String>,
    release_date: String,
    cve_count: i32,
    security_info_url: Option<String>,
    actively_exploited: bool,
    cves: serde_json::Value,
    first_seen_at: chrono::DateTime<chrono::Utc>,
    last_seen_at: chrono::DateTime<chrono::Utc>,
}

fn row_to_history(r: &AppleReleaseRow) -> AppleReleaseHistoryEntry {
    AppleReleaseHistoryEntry {
        platform: r.platform.clone(),
        version: r.version.clone(),
        update_name: r.update_name.clone(),
        release_date: r.release_date.clone(),
        cve_count: r.cve_count as i64,
        security_info_url: r.security_info_url.clone(),
        actively_exploited: r.actively_exploited,
        first_seen_at: r.first_seen_at.to_rfc3339(),
        last_seen_at: r.last_seen_at.to_rfc3339(),
    }
}

fn row_to_cves(r: &AppleReleaseRow) -> Vec<AppleCve> {
    serde_json::from_value(r.cves.clone()).unwrap_or_default()
}

/// Upserts one (platform, version) release row. Best-effort: a Postgres outage must never
/// break the live proxy response.
pub async fn save_apple_release(platform: &str, release: &AppleRelease, cves: &[AppleCve]) {
    let Some(pool) = db::pool() else { return };
    let Some(version) = release.version.as_ref() else {
        return;
    };

    let result = sqlx::query(
        "INSERT INTO apple_releases (platform, version, update_name, release_date, cve_count, security_info_url, actively_exploited, cves, last_seen_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8, now()) ON CONFLICT (platform, version) DO UPDATE SET update_name = EXCLUDED.update_name, release_date = EXCLUDED.release_date, cve_count = EXCLUDED.cve_count, security_info_url = EXCLUDED.security_info_url, actively_exploited = EXCLUDED.actively_exploited, cves = EXCLUDED.cves, last_seen_at = now()",
    )
    .bind(platform)
    .bind(version)
    .bind(&release.update_name)
    .bind(&release.release_date)
    .bind(release.cve_count as i32)
    .bind(&release.security_info_url)
    .bind(release.actively_exploited)
    .bind(sqlx::types::Json(serde_json::to_value(cves).unwrap_or(serde_json::Value::Array(Vec::new()))))
    .execute(&pool)
    .await;

    match result {
        Ok(_) => metrics::increment("db.write.success"),
        Err(e) => {
            metrics::increment("db.write.failure");
            tracing::warn!(
                platform,
                version,
                "Failed to persist Apple release to Postgres: {e}"
            );
        }
    }
}

/// Most recent release per platform, used to warm the in-memory cache on a cold start.
pub async fn load_latest_apple_releases(
) -> HashMap<String, Option<(AppleReleaseHistoryEntry, Vec<AppleCve>)>> {
    let mut result: HashMap<String, Option<(AppleReleaseHistoryEntry, Vec<AppleCve>)>> =
        HashMap::new();
    result.insert("ios".to_string(), None);
    result.insert("macos".to_string(), None);

    let Some(pool) = db::pool() else {
        return result;
    };

    for platform in ["ios", "macos"] {
        let row: Option<AppleReleaseRow> = sqlx::query_as::<_, AppleReleaseRow>(
            "SELECT platform, version, update_name, release_date, cve_count, security_info_url, actively_exploited, cves, first_seen_at, last_seen_at FROM apple_releases WHERE platform = $1 ORDER BY last_seen_at DESC LIMIT 1",
        )
        .bind(platform)
        .fetch_optional(&pool)
        .await
        .map_err(|e| tracing::warn!("Failed to load latest Apple releases from Postgres: {e}"))
        .ok()
        .flatten();

        if let Some(row) = row {
            let entry = row_to_history(&row);
            let cves = row_to_cves(&row);
            result.insert(platform.to_string(), Some((entry, cves)));
        }
    }
    result
}

/// Per-CVE detail for one specific (platform, version) release. Returns None when there's no
/// such row (or Postgres isn't configured) — callers fall back to the in-memory cache.
pub async fn load_apple_release_cves(platform: &str, version: &str) -> Option<Vec<AppleCve>> {
    let pool = db::pool()?;
    let row: AppleReleaseRow = sqlx::query_as::<_, AppleReleaseRow>(
        "SELECT platform, version, update_name, release_date, cve_count, security_info_url, actively_exploited, cves, first_seen_at, last_seen_at FROM apple_releases WHERE platform = $1 AND version = $2",
    )
    .bind(platform)
    .bind(version)
    .fetch_optional(&pool)
    .await
    .map_err(|e| tracing::warn!("Failed to load Apple release CVE detail from Postgres: {e}"))
    .ok()
    .flatten()?;

    Some(row_to_cves(&row))
}

/// Full release history for one platform, newest first (bulky per-CVE detail excluded).
pub async fn load_apple_release_history(
    platform: &str,
    limit: i64,
) -> Vec<AppleReleaseHistoryEntry> {
    let Some(pool) = db::pool() else {
        return Vec::new();
    };

    let rows: Vec<AppleReleaseRow> = sqlx::query_as(
        "SELECT platform, version, update_name, release_date, cve_count, security_info_url, actively_exploited, cves, first_seen_at, last_seen_at FROM apple_releases WHERE platform = $1 ORDER BY last_seen_at DESC LIMIT $2",
    )
    .bind(platform)
    .bind(limit)
    .fetch_all(&pool)
    .await
    .map_err(|e| tracing::warn!("Failed to load Apple release history from Postgres: {e}"))
    .ok()
    .unwrap_or_default();

    rows.iter().map(row_to_history).collect()
}
