//! Postgres persistence for CVE snapshots, tracked-field changes, search and trend.
//! Ported from artifacts/api-server/src/lib/cve-store.ts. Every function degrades to a
//! `null`/`[]`/no-op when Postgres isn't configured (see db.rs).

use std::collections::HashMap;

use serde::Serialize;
use sqlx::Transaction;

use crate::db;
use crate::metrics;
use crate::models::{CveChange, CveEntry, DeviceType, Platform, TrendBucket};
use crate::nvd::to_millis;
use crate::severity::Severity;

const TRACKED_FIELDS: [&str; 4] = ["severity", "cvssScore", "hasKnownPatch", "isKnownExploited"];

// ─── enum ↔ TEXT helpers ──────────────────────────────────────────────────────

fn severity_to_db(s: Option<Severity>) -> Option<String> {
    s.map(|s| {
        match s {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
        }
        .to_string()
    })
}

fn severity_from_db(s: Option<String>) -> Option<Severity> {
    match s.as_deref() {
        Some("CRITICAL") => Some(Severity::Critical),
        Some("HIGH") => Some(Severity::High),
        Some("MEDIUM") => Some(Severity::Medium),
        Some("LOW") => Some(Severity::Low),
        _ => None,
    }
}

fn device_type_to_db(d: DeviceType) -> String {
    match d {
        DeviceType::Endpoint => "Endpoint",
        DeviceType::EndpointVm => "Endpoint VM",
        DeviceType::Server => "Server",
        DeviceType::Network => "Network",
        DeviceType::Cloud => "Cloud",
        DeviceType::Mobile => "Mobile",
        DeviceType::Other => "Other",
    }
    .to_string()
}

fn device_type_from_db(s: &str) -> DeviceType {
    match s {
        "Endpoint" => DeviceType::Endpoint,
        "Endpoint VM" => DeviceType::EndpointVm,
        "Server" => DeviceType::Server,
        "Network" => DeviceType::Network,
        "Cloud" => DeviceType::Cloud,
        "Mobile" => DeviceType::Mobile,
        _ => DeviceType::Other,
    }
}

fn json<T: Serialize>(v: &T) -> serde_json::Value {
    serde_json::to_value(v).unwrap_or(serde_json::Value::Array(Vec::new()))
}

fn parse_dt(s: &str) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(to_millis(s))
        .unwrap_or(chrono::DateTime::<chrono::Utc>::UNIX_EPOCH)
}

fn vec_strings(v: &serde_json::Value) -> Vec<String> {
    serde_json::from_value(v.clone()).unwrap_or_default()
}

fn vec_platforms(v: &serde_json::Value) -> Vec<Platform> {
    serde_json::from_value(v.clone()).unwrap_or_default()
}

// ─── Row type ──────────────────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct SnapshotRow {
    cve_id: String,
    description: String,
    published_date: chrono::DateTime<chrono::Utc>,
    last_modified_date: chrono::DateTime<chrono::Utc>,
    severity: Option<String>,
    cvss_score: Option<f32>,
    cvss_vector: Option<String>,
    has_known_patch: bool,
    is_known_exploited: bool,
    vendor: Option<String>,
    device_type: String,
    platforms: serde_json::Value,
    affected_products: serde_json::Value,
    patch_urls: serde_json::Value,
    cwe_ids: serde_json::Value,
    reference_urls: serde_json::Value,
}

fn row_to_entry(r: &SnapshotRow) -> CveEntry {
    CveEntry {
        cve_id: r.cve_id.clone(),
        description: r.description.clone(),
        published_date: r.published_date.to_rfc3339(),
        last_modified_date: r.last_modified_date.to_rfc3339(),
        severity: severity_from_db(r.severity.clone()),
        cvss_score: r.cvss_score.map(|s| s as f64),
        cvss_vector: r.cvss_vector.clone(),
        epss_score: None,
        epss_percentile: None,
        ssvc_exploitation: None,
        ssvc_automatable: None,
        ssvc_technical_impact: None,
        has_known_patch: r.has_known_patch,
        is_known_exploited: r.is_known_exploited,
        affected_products: vec_strings(&r.affected_products),
        patch_urls: vec_strings(&r.patch_urls),
        references: vec_strings(&r.reference_urls),
        vendor: r.vendor.clone(),
        cwe_ids: vec_strings(&r.cwe_ids),
        platforms: vec_platforms(&r.platforms),
        device_type: device_type_from_db(&r.device_type),
    }
}

// ─── Reads the last-persisted state, used to warm the cache on a cold start ────

pub async fn load_cve_snapshots() -> Option<Vec<CveEntry>> {
    let pool = db::pool()?;
    let rows: Vec<SnapshotRow> = sqlx::query_as("SELECT cve_id, description, published_date, last_modified_date, severity, cvss_score, cvss_vector, has_known_patch, is_known_exploited, vendor, device_type, platforms, affected_products, patch_urls, cwe_ids, reference_urls FROM cve_snapshots")
        .fetch_all(&pool)
        .await
        .map_err(|e| tracing::warn!("Failed to load CVE snapshots from Postgres: {e}"))
        .ok()?;
    Some(rows.iter().map(row_to_entry).collect())
}

// ─── Persist the latest fetch + log tracked-field changes (best-effort) ───────

const UPSERT_SQL: &str = "INSERT INTO cve_snapshots (cve_id, description, published_date, last_modified_date, severity, cvss_score, cvss_vector, has_known_patch, is_known_exploited, vendor, device_type, platforms, affected_products, patch_urls, cwe_ids, reference_urls, last_seen_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16, now()) ON CONFLICT (cve_id) DO UPDATE SET description = EXCLUDED.description, published_date = EXCLUDED.published_date, last_modified_date = EXCLUDED.last_modified_date, severity = EXCLUDED.severity, cvss_score = EXCLUDED.cvss_score, cvss_vector = EXCLUDED.cvss_vector, has_known_patch = EXCLUDED.has_known_patch, is_known_exploited = EXCLUDED.is_known_exploited, vendor = EXCLUDED.vendor, device_type = EXCLUDED.device_type, platforms = EXCLUDED.platforms, affected_products = EXCLUDED.affected_products, patch_urls = EXCLUDED.patch_urls, cwe_ids = EXCLUDED.cwe_ids, reference_urls = EXCLUDED.reference_urls, last_seen_at = now()";

async fn upsert_snapshot(
    tx: &mut Transaction<'_, sqlx::Postgres>,
    entry: &CveEntry,
) -> Result<(), sqlx::Error> {
    sqlx::query(UPSERT_SQL)
        .bind(&entry.cve_id)
        .bind(&entry.description)
        .bind(parse_dt(&entry.published_date))
        .bind(parse_dt(&entry.last_modified_date))
        .bind(severity_to_db(entry.severity))
        .bind(entry.cvss_score.map(|s| s as f32))
        .bind(&entry.cvss_vector)
        .bind(entry.has_known_patch)
        .bind(entry.is_known_exploited)
        .bind(&entry.vendor)
        .bind(device_type_to_db(entry.device_type))
        .bind(sqlx::types::Json(json(&entry.platforms)))
        .bind(sqlx::types::Json(json(&entry.affected_products)))
        .bind(sqlx::types::Json(json(&entry.patch_urls)))
        .bind(sqlx::types::Json(json(&entry.cwe_ids)))
        .bind(sqlx::types::Json(json(&entry.references)))
        .execute(&mut **tx)
        .await?;
    Ok(())
}

fn tracked_value(
    field: &str,
    existing: &SnapshotRow,
    entry: &CveEntry,
) -> (Option<String>, Option<String>) {
    let old: Option<String> = match field {
        "severity" => existing.severity.clone(),
        "cvssScore" => existing.cvss_score.map(|s| s.to_string()),
        "hasKnownPatch" => Some(existing.has_known_patch.to_string()),
        "isKnownExploited" => Some(existing.is_known_exploited.to_string()),
        _ => None,
    };
    let new: Option<String> = match field {
        "severity" => severity_to_db(entry.severity),
        "cvssScore" => entry.cvss_score.map(|s| (s as f32).to_string()),
        "hasKnownPatch" => Some(entry.has_known_patch.to_string()),
        "isKnownExploited" => Some(entry.is_known_exploited.to_string()),
        _ => None,
    };
    (old, new)
}

pub async fn save_cve_snapshots(entries: &[CveEntry]) {
    let Some(pool) = db::pool() else { return };
    if entries.is_empty() {
        return;
    }

    let result: Result<(), sqlx::Error> = async {
        let mut tx = pool.begin().await?;

        let ids: Vec<String> = entries.iter().map(|e| e.cve_id.clone()).collect();
        let existing: Vec<SnapshotRow> = sqlx::query_as("SELECT cve_id, description, published_date, last_modified_date, severity, cvss_score, cvss_vector, has_known_patch, is_known_exploited, vendor, device_type, platforms, affected_products, patch_urls, cwe_ids, reference_urls FROM cve_snapshots WHERE cve_id = ANY($1)")
            .bind(&ids)
            .fetch_all(&mut *tx)
            .await?;
        let existing_by_id: HashMap<String, SnapshotRow> =
            existing.into_iter().map(|r| (r.cve_id.clone(), r)).collect();

        let mut change_rows: Vec<CveChange> = Vec::new();
        for entry in entries {
            if let Some(existing) = existing_by_id.get(&entry.cve_id) {
                for field in TRACKED_FIELDS {
                    let (old, new) = tracked_value(field, existing, entry);
                    if old != new {
                        change_rows.push(CveChange {
                            cve_id: entry.cve_id.clone(),
                            field: field.to_string(),
                            old_value: old,
                            new_value: new,
                            changed_at: String::new(), // set by DB default
                        });
                    }
                }
            }
            upsert_snapshot(&mut tx, entry).await?;
        }

        for change in &change_rows {
            sqlx::query("INSERT INTO cve_changes (cve_id, field, old_value, new_value) VALUES ($1, $2, $3, $4)")
                .bind(&change.cve_id)
                .bind(&change.field)
                .bind(&change.old_value)
                .bind(&change.new_value)
                .execute(&mut *tx)
                .await?;
        }

        tx.commit().await?;
        metrics::increment("db.write.success");
        Ok(())
    }
    .await;

    if let Err(e) = result {
        metrics::increment("db.write.failure");
        tracing::warn!("Failed to persist CVE snapshots to Postgres: {e}");
    }
}

// ─── Recent tracked-field changes, newest first ───────────────────────────────

pub async fn load_recent_cve_changes(
    limit: i64,
    field: Option<&str>,
    cve_id: Option<&str>,
    offset: i64,
) -> Vec<CveChange> {
    let Some(pool) = db::pool() else {
        return Vec::new();
    };

    let mut qb = sqlx::QueryBuilder::new(
        "SELECT cve_id, field, old_value, new_value, changed_at FROM cve_changes",
    );
    let mut first = true;
    if let Some(f) = field {
        qb.push(" WHERE field = ");
        qb.push_bind(f);
        first = false;
    }
    if let Some(c) = cve_id {
        qb.push(if first { " WHERE " } else { " AND " });
        qb.push("cve_id = ");
        qb.push_bind(c);
    }
    qb.push(" ORDER BY changed_at DESC LIMIT ");
    qb.push_bind(limit);
    qb.push(" OFFSET ");
    qb.push_bind(offset);

    #[derive(sqlx::FromRow)]
    struct ChangeRow {
        cve_id: String,
        field: String,
        old_value: Option<String>,
        new_value: Option<String>,
        changed_at: chrono::DateTime<chrono::Utc>,
    }

    match qb.build_query_as::<ChangeRow>().fetch_all(&pool).await {
        Ok(rows) => rows
            .into_iter()
            .map(|r| CveChange {
                cve_id: r.cve_id,
                field: r.field,
                old_value: r.old_value,
                new_value: r.new_value,
                changed_at: r.changed_at.to_rfc3339(),
            })
            .collect(),
        Err(e) => {
            tracing::warn!("Failed to load CVE change history from Postgres: {e}");
            Vec::new()
        }
    }
}

// ─── Search the persisted snapshot table ──────────────────────────────────────

pub struct CveSearchFilters {
    pub q: Option<String>,
    pub cwe: Option<String>,
    pub severity: Option<Severity>,
    pub exploited: Option<bool>,
}

pub async fn search_cve_snapshots(filters: &CveSearchFilters, limit: i64) -> Option<Vec<CveEntry>> {
    let pool = db::pool()?;

    let mut qb = sqlx::QueryBuilder::new("SELECT cve_id, description, published_date, last_modified_date, severity, cvss_score, cvss_vector, has_known_patch, is_known_exploited, vendor, device_type, platforms, affected_products, patch_urls, cwe_ids, reference_urls FROM cve_snapshots");
    let mut first = true;

    if let Some(q) = &filters.q {
        qb.push(" WHERE (cve_id ILIKE ");
        qb.push_bind(format!("%{q}%"));
        qb.push(" OR description ILIKE ");
        qb.push_bind(format!("%{q}%"));
        qb.push(" OR vendor ILIKE ");
        qb.push_bind(format!("%{q}%"));
        qb.push(")");
        first = false;
    }
    if let Some(cwe) = &filters.cwe {
        qb.push(if first { " WHERE " } else { " AND " });
        qb.push("cwe_ids @> ");
        qb.push_bind(serde_json::to_value(vec![cwe]).unwrap());
        qb.push("::jsonb");
        first = false;
    }
    if let Some(sev) = filters.severity {
        qb.push(if first { " WHERE " } else { " AND " });
        qb.push("severity = ");
        qb.push_bind(severity_to_db(Some(sev)));
        first = false;
    }
    if filters.exploited == Some(true) {
        qb.push(if first { " WHERE " } else { " AND " });
        qb.push("is_known_exploited = true");
    }
    qb.push(" ORDER BY last_modified_date DESC LIMIT ");
    qb.push_bind(limit);

    match qb.build_query_as::<SnapshotRow>().fetch_all(&pool).await {
        Ok(rows) => Some(rows.iter().map(row_to_entry).collect()),
        Err(e) => {
            tracing::warn!("Failed to search CVE snapshots in Postgres: {e}");
            None
        }
    }
}

// ─── Per-day severity counts over a trailing window ───────────────────────────

pub async fn load_trend_buckets(days: i64) -> Option<Vec<TrendBucket>> {
    let pool = db::pool()?;

    #[derive(sqlx::FromRow)]
    struct TrendRow {
        day: String,
        severity: Option<String>,
        count: i64,
    }

    let rows: Vec<TrendRow> = sqlx::query_as(
        "SELECT to_char(date_trunc('day', published_date), 'YYYY-MM-DD') AS day, severity, count(*)::bigint AS count FROM cve_snapshots WHERE published_date >= now() - ($1 || ' days')::interval GROUP BY 1, severity",
    )
    .bind(days.to_string())
    .fetch_all(&pool)
    .await
    .map_err(|e| tracing::warn!("Failed to load CVE trend buckets from Postgres: {e}"))
    .ok()?;

    // Seed every day in the window so a quiet day still shows zero counts.
    let mut day_map: HashMap<String, TrendBucket> = HashMap::new();
    let now = chrono::Utc::now();
    for d in 0..days {
        let date = (now - chrono::Duration::days(d))
            .format("%Y-%m-%d")
            .to_string();
        day_map.insert(
            date.clone(),
            TrendBucket {
                date,
                total: 0,
                critical: 0,
                high: 0,
                medium: 0,
                low: 0,
            },
        );
    }

    for row in &rows {
        let Some(bucket) = day_map.get_mut(&row.day) else {
            continue;
        };
        let count = row.count;
        bucket.total += count;
        match row.severity.as_deref() {
            Some("CRITICAL") => bucket.critical += count,
            Some("HIGH") => bucket.high += count,
            Some("MEDIUM") => bucket.medium += count,
            Some("LOW") => bucket.low += count,
            _ => {}
        }
    }

    let mut buckets: Vec<TrendBucket> = day_map.into_values().collect();
    buckets.sort_by(|a, b| a.date.cmp(&b.date));
    Some(buckets)
}
