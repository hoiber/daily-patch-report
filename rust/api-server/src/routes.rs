use std::collections::HashMap;

use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use regex::Regex;

use crate::cache::cache;
use crate::kev::fetch_kev_catalog;
use crate::models::{
    CveChange, CveDetail, CveEntry, CveSummary, ErrorResponse, HealthStatus, KevEntry, Platform,
    PlatformGroup, TrendBucket, VendorCount, WeeklyDigest,
};
use crate::nvd::{fetch_cve_by_id, fetch_daily_cves, fetch_weekly_cves, sort_weekly};
use crate::severity::{parse_severity_name, Severity};

type ApiResult<T> = Result<Json<T>, (StatusCode, Json<ErrorResponse>)>;

fn bad_request(field: &str) -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::BAD_REQUEST,
        Json(ErrorResponse {
            error: format!("Invalid request parameter(s): {field}"),
        }),
    )
}

fn upstream(msg: &str) -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::BAD_GATEWAY,
        Json(ErrorResponse {
            error: msg.to_string(),
        }),
    )
}

fn not_found(msg: &str) -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::NOT_FOUND,
        Json(ErrorResponse {
            error: msg.to_string(),
        }),
    )
}

// ─── Query validation ─────────────────────────────────────────────────────────

fn parse_weekly(q: &HashMap<String, String>) -> Result<(Option<Severity>, bool), &'static str> {
    let severity = match q.get("severity") {
        None => None,
        Some(s) => match parse_severity_name(s) {
            Some(x) => Some(x),
            None => return Err("severity"),
        },
    };
    let patched_only = match q.get("patchedOnly") {
        None => false,
        Some(v) => match v.parse::<bool>() {
            Ok(b) => b,
            Err(_) => return Err("patchedOnly"),
        },
    };
    Ok((severity, patched_only))
}

struct SearchQuery {
    q: Option<String>,
    cwe: Option<String>,
    severity: Option<Severity>,
    exploited: Option<bool>,
    min_epss: Option<f64>,
    limit: usize,
}

const CWE_RE: &str = r"^CWE-[0-9]{1,6}$";

fn parse_search(q: &HashMap<String, String>) -> Result<SearchQuery, &'static str> {
    let q_text = match q.get("q") {
        Some(s) if s.len() < 2 => return Err("q"),
        Some(s) => Some(s.clone()),
        None => None,
    };
    let cwe_re = Regex::new(CWE_RE).unwrap();
    let cwe = match q.get("cwe") {
        Some(s) if !cwe_re.is_match(s) => return Err("cwe"),
        Some(s) => Some(s.clone()),
        None => None,
    };
    let severity = match q.get("severity") {
        None => None,
        Some(s) => match parse_severity_name(s) {
            Some(x) => Some(x),
            None => return Err("severity"),
        },
    };
    let exploited = match q.get("exploited") {
        None => None,
        Some(v) => match v.parse::<bool>() {
            Ok(b) => Some(b),
            Err(_) => return Err("exploited"),
        },
    };
    let min_epss = match q.get("minEpss") {
        None => None,
        Some(v) => match v.parse::<f64>() {
            Ok(x) if (0.0..=1.0).contains(&x) => Some(x),
            _ => return Err("minEpss"),
        },
    };
    let limit = match q.get("limit") {
        None => 25,
        Some(v) => match v.parse::<usize>() {
            Ok(x) if x <= 100 => x,
            _ => return Err("limit"),
        },
    };
    Ok(SearchQuery {
        q: q_text,
        cwe,
        severity,
        exploited,
        min_epss,
        limit,
    })
}

const TRACKED_FIELDS: [&str; 4] = ["severity", "cvssScore", "hasKnownPatch", "isKnownExploited"];

fn validate_changes(q: &HashMap<String, String>) -> Result<(), &'static str> {
    if let Some(v) = q.get("limit") {
        if v.parse::<i64>().is_err() {
            return Err("limit");
        }
    }
    if let Some(v) = q.get("offset") {
        if v.parse::<i64>().is_err() {
            return Err("offset");
        }
    }
    if let Some(v) = q.get("field") {
        if !TRACKED_FIELDS.contains(&v.as_str()) {
            return Err("field");
        }
    }
    Ok(())
}

fn validate_trend(q: &HashMap<String, String>) -> Result<(), &'static str> {
    if let Some(v) = q.get("days") {
        match v.parse::<i64>() {
            Ok(d) if (1..=90).contains(&d) => {}
            _ => return Err("days"),
        }
    }
    Ok(())
}

fn validate_kev_limit(q: &HashMap<String, String>) -> Result<(), &'static str> {
    if let Some(v) = q.get("limit") {
        if v.parse::<i64>().is_err() {
            return Err("limit");
        }
    }
    Ok(())
}

// ─── Handlers ─────────────────────────────────────────────────────────────────

async fn health() -> Json<HealthStatus> {
    Json(HealthStatus {
        status: "ok".to_string(),
    })
}

async fn weekly(Query(q): Query<HashMap<String, String>>) -> ApiResult<Vec<CveEntry>> {
    let (severity, patched_only) = match parse_weekly(&q) {
        Ok(x) => x,
        Err(f) => return Err(bad_request(f)),
    };
    let kev_map = match fetch_kev_catalog().await {
        Ok(m) => m,
        Err(e) => {
            tracing::error!(error = %e, "Failed to fetch KEV catalog");
            return Err(upstream("Failed to fetch CVE data from NVD"));
        }
    };
    let mut cves = match fetch_weekly_cves(&kev_map, false).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "Failed to fetch weekly CVEs");
            return Err(upstream("Failed to fetch CVE data from NVD"));
        }
    };
    if let Some(sev) = severity {
        cves.retain(|c| c.severity == Some(sev));
    }
    if patched_only {
        cves.retain(|c| c.has_known_patch);
    }
    sort_weekly(&mut cves);
    Ok(Json(cves))
}

async fn daily(Query(q): Query<HashMap<String, String>>) -> ApiResult<Vec<CveEntry>> {
    let (severity, patched_only) = match parse_weekly(&q) {
        Ok(x) => x,
        Err(f) => return Err(bad_request(f)),
    };
    let kev_map = match fetch_kev_catalog().await {
        Ok(m) => m,
        Err(e) => {
            tracing::error!(error = %e, "Failed to fetch KEV catalog");
            return Err(upstream("Failed to fetch CVE data from NVD"));
        }
    };
    let mut cves = match fetch_daily_cves(&kev_map).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "Failed to fetch daily CVEs");
            return Err(upstream("Failed to fetch CVE data from NVD"));
        }
    };
    if let Some(sev) = severity {
        cves.retain(|c| c.severity == Some(sev));
    }
    if patched_only {
        cves.retain(|c| c.has_known_patch);
    }
    Ok(Json(cves))
}

async fn kev(Query(q): Query<HashMap<String, String>>) -> ApiResult<Vec<KevEntry>> {
    if let Err(f) = validate_kev_limit(&q) {
        return Err(bad_request(f));
    }
    let kev_map = match fetch_kev_catalog().await {
        Ok(m) => m,
        Err(e) => {
            tracing::error!(error = %e, "Failed to fetch KEV list");
            return Err(upstream("Failed to fetch CISA KEV data"));
        }
    };
    let mut entries: Vec<KevEntry> = kev_map.into_values().collect();
    entries.sort_by(|a, b| b.date_added.cmp(&a.date_added));
    Ok(Json(entries))
}

async fn changes(Query(q): Query<HashMap<String, String>>) -> ApiResult<Vec<CveChange>> {
    if let Err(f) = validate_changes(&q) {
        return Err(bad_request(f));
    }
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(20);
    let field = q.get("field").map(|s| s.as_str());
    let cve_id = q.get("cveId").map(|s| s.as_str());
    let offset = q
        .get("offset")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    Ok(Json(
        crate::cve_store::load_recent_cve_changes(limit, field, cve_id, offset).await,
    ))
}

async fn trend(Query(q): Query<HashMap<String, String>>) -> ApiResult<Vec<TrendBucket>> {
    if let Err(f) = validate_trend(&q) {
        return Err(bad_request(f));
    }
    let days = q
        .get("days")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(30);
    Ok(Json(
        crate::cve_store::load_trend_buckets(days)
            .await
            .unwrap_or_default(),
    ))
}

async fn search(Query(q): Query<HashMap<String, String>>) -> ApiResult<Vec<CveEntry>> {
    let sq = match parse_search(&q) {
        Ok(s) => s,
        Err(f) => return Err(bad_request(f)),
    };
    if sq.q.is_none()
        && sq.cwe.is_none()
        && sq.severity.is_none()
        && sq.exploited.is_none()
        && sq.min_epss.is_none()
    {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Provide q or at least one filter".to_string(),
            }),
        ));
    }

    // Postgres-backed search when available. EPSS isn't persisted, so `minEpss` always
    // falls through to the in-memory cache (search_cve_snapshots returns None without a DB).
    if sq.min_epss.is_none() {
        if let Some(results) = crate::cve_store::search_cve_snapshots(
            &crate::cve_store::CveSearchFilters {
                q: sq.q.clone(),
                cwe: sq.cwe.clone(),
                severity: sq.severity,
                exploited: sq.exploited,
            },
            sq.limit as i64,
        )
        .await
        {
            return Ok(Json(results));
        }
    }

    let kev_map = match fetch_kev_catalog().await {
        Ok(m) => m,
        Err(e) => {
            tracing::error!(error = %e, "Failed to search CVEs");
            return Err(upstream("Failed to search CVE data"));
        }
    };
    let cves = match fetch_weekly_cves(&kev_map, false).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "Failed to search CVEs");
            return Err(upstream("Failed to search CVE data"));
        }
    };

    let needle = sq.q.as_ref().map(|s| s.to_lowercase());
    let mut filtered: Vec<CveEntry> = cves
        .into_iter()
        .filter(|c| {
            let text_ok = match &needle {
                None => true,
                Some(n) => {
                    c.cve_id.to_lowercase().contains(n)
                        || c.description.to_lowercase().contains(n)
                        || c.vendor.as_deref().unwrap_or("").to_lowercase().contains(n)
                }
            };
            text_ok
                && sq.cwe.as_ref().is_none_or(|cw| c.cwe_ids.contains(cw))
                && sq.severity.is_none_or(|s| c.severity == Some(s))
                && sq
                    .exploited
                    .is_none_or(|flag| !flag || c.is_known_exploited)
                && sq
                    .min_epss
                    .is_none_or(|m| c.epss_score.unwrap_or(-1.0) >= m)
        })
        .collect();

    if sq.min_epss.is_some() {
        filtered.sort_by(|a, b| {
            b.epss_score
                .unwrap_or(0.0)
                .partial_cmp(&a.epss_score.unwrap_or(0.0))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
    }
    filtered.truncate(sq.limit);
    Ok(Json(filtered))
}

async fn cve_by_id(Path(cve_id): Path<String>) -> ApiResult<CveDetail> {
    let kev_map = match fetch_kev_catalog().await {
        Ok(m) => m,
        Err(e) => {
            tracing::error!(error = %e, "Failed to fetch CVE by ID");
            return Err(upstream("Failed to fetch CVE data"));
        }
    };

    // Try the daily cache first.
    if let Some(daily) = cache().daily.lock().unwrap().as_ref() {
        if let Some(entry) = daily.value.iter().find(|c| c.cve_id == cve_id) {
            return Ok(Json(CveDetail {
                entry: entry.clone(),
                kev_details: kev_map.get(&cve_id).cloned(),
            }));
        }
    }

    let entry = match fetch_cve_by_id(&cve_id, &kev_map).await {
        Ok(Some(e)) => e,
        Ok(None) => return Err(not_found("CVE not found")),
        Err(e) => {
            tracing::error!(error = %e, "Failed to fetch CVE by ID");
            return Err(upstream("Failed to fetch CVE data"));
        }
    };

    Ok(Json(CveDetail {
        entry,
        kev_details: kev_map.get(&cve_id).cloned(),
    }))
}

// ─── Metrics ──────────────────────────────────────────────────────────────────

const FETCH_SOURCES: [&str; 9] = [
    "daily",
    "weekly",
    "kev",
    "ptReleases",
    "ptDigest",
    "epss",
    "alerts",
    "cveOrg",
    "redhat",
];

async fn metrics() -> Json<serde_json::Value> {
    let mut cache_hits = serde_json::Map::new();
    let mut cache_misses = serde_json::Map::new();
    for (key, value) in crate::metrics::all_counters() {
        if let Some(k) = key.strip_prefix("cache.hit.") {
            cache_hits.insert(k.to_string(), serde_json::Value::from(value));
        } else if let Some(k) = key.strip_prefix("cache.miss.") {
            cache_misses.insert(k.to_string(), serde_json::Value::from(value));
        }
    }

    let mut last_fetch = serde_json::Map::new();
    let mut last_error = serde_json::Map::new();
    for source in FETCH_SOURCES {
        last_fetch.insert(
            source.to_string(),
            crate::metrics::get_gauge(&format!("lastFetch.{source}"))
                .map(serde_json::Value::String)
                .unwrap_or(serde_json::Value::Null),
        );
        last_error.insert(
            source.to_string(),
            crate::metrics::get_gauge(&format!("lastError.{source}"))
                .and_then(|raw| serde_json::from_str(&raw).ok())
                .unwrap_or(serde_json::Value::Null),
        );
    }

    Json(serde_json::json!({
        "cacheHits": cache_hits,
        "cacheMisses": cache_misses,
        "lastFetch": last_fetch,
        "lastError": last_error,
        "db": {
            "configured": crate::db::is_configured(),
            "writeSuccesses": crate::metrics::get_counter("db.write.success"),
            "writeFailures": crate::metrics::get_counter("db.write.failure"),
        },
    }))
}

// ─── Summary / weekly digest ─────────────────────────────────────────────────

fn count(cves: &[&CveEntry], pred: impl Fn(&CveEntry) -> bool) -> i64 {
    cves.iter().filter(|c| pred(c)).count() as i64
}

fn is_sev(c: &CveEntry, s: Severity) -> bool {
    c.severity == Some(s)
}

/// GET /cves/summary: counts over the last 24h. Mirrors routes/cves.ts.
async fn summary() -> ApiResult<CveSummary> {
    let kev_map = match fetch_kev_catalog().await {
        Ok(m) => m,
        Err(e) => {
            tracing::error!(error = %e, "Failed to compute CVE summary");
            return Err(upstream("Failed to fetch summary data"));
        }
    };
    let cves = match fetch_daily_cves(&kev_map).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "Failed to compute CVE summary");
            return Err(upstream("Failed to fetch summary data"));
        }
    };
    let all: Vec<&CveEntry> = cves.iter().collect();

    // Top vendors by count; ties keep first-seen order, as the TS Map sort does.
    let mut vendor_counts: Vec<(String, i64)> = Vec::new();
    for c in &cves {
        if let Some(v) = c.vendor.as_deref().filter(|v| !v.is_empty()) {
            match vendor_counts.iter_mut().find(|(name, _)| name == v) {
                Some((_, n)) => *n += 1,
                None => vendor_counts.push((v.to_string(), 1)),
            }
        }
    }
    vendor_counts.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    let top_vendors = vendor_counts
        .into_iter()
        .take(10)
        .map(|(vendor, count)| VendorCount { vendor, count })
        .collect();

    // The report date is the calendar day in Brisbane (UTC+10, no daylight saving).
    let brisbane = chrono::FixedOffset::east_opt(10 * 3600).unwrap();
    let report_date = chrono::Utc::now()
        .with_timezone(&brisbane)
        .format("%Y-%m-%d")
        .to_string();

    Ok(Json(CveSummary {
        report_date,
        total_new: all.len() as i64,
        critical: count(&all, |c| is_sev(c, Severity::Critical)),
        high: count(&all, |c| is_sev(c, Severity::High)),
        medium: count(&all, |c| is_sev(c, Severity::Medium)),
        low: count(&all, |c| is_sev(c, Severity::Low)),
        patched: count(&all, |c| c.has_known_patch),
        unpatched: count(&all, |c| !c.has_known_patch),
        known_exploited: count(&all, |c| c.is_known_exploited),
        // KEV additions today aren't directly queryable without a date diff (same as TS).
        new_kev_entries: 0,
        top_vendors,
    }))
}

const ALL_PLATFORMS: [Platform; 11] = [
    Platform::Windows,
    Platform::MacOS,
    Platform::Linux,
    Platform::IOS,
    Platform::Android,
    Platform::Network,
    Platform::Server,
    Platform::Cloud,
    Platform::Browser,
    Platform::Firmware,
    Platform::Other,
];

fn digest_severity_rank(s: Option<Severity>) -> u8 {
    match s {
        Some(Severity::Critical) => 0,
        Some(Severity::High) => 1,
        Some(Severity::Medium) => 2,
        Some(Severity::Low) => 3,
        None => 4,
    }
}

/// GET /cves/digest: per-platform and per-day breakdown of the weekly list.
/// Mirrors routes/cves.ts.
async fn digest() -> ApiResult<WeeklyDigest> {
    let kev_map = match fetch_kev_catalog().await {
        Ok(m) => m,
        Err(e) => {
            tracing::error!(error = %e, "Failed to build weekly digest");
            return Err(upstream("Failed to fetch weekly digest data"));
        }
    };
    let cves = match fetch_weekly_cves(&kev_map, false).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "Failed to build weekly digest");
            return Err(upstream("Failed to fetch weekly digest data"));
        }
    };
    Ok(Json(build_digest(&cves, chrono::Utc::now())))
}

fn build_digest(cves: &[CveEntry], now: chrono::DateTime<chrono::Utc>) -> WeeklyDigest {
    let week_ago = now - chrono::Duration::days(7);
    let all: Vec<&CveEntry> = cves.iter().collect();

    let mut platform_groups: Vec<PlatformGroup> = ALL_PLATFORMS
        .iter()
        .map(|&platform| {
            let group: Vec<&CveEntry> = cves
                .iter()
                .filter(|c| c.platforms.contains(&platform))
                .collect();
            let mut top: Vec<&CveEntry> = group.clone();
            // Stable sort, like Array.prototype.sort: severity, then CVSS descending.
            top.sort_by(|a, b| {
                digest_severity_rank(a.severity)
                    .cmp(&digest_severity_rank(b.severity))
                    .then_with(|| {
                        b.cvss_score
                            .unwrap_or(0.0)
                            .partial_cmp(&a.cvss_score.unwrap_or(0.0))
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
            });
            PlatformGroup {
                platform,
                total: group.len() as i64,
                critical: count(&group, |c| is_sev(c, Severity::Critical)),
                high: count(&group, |c| is_sev(c, Severity::High)),
                medium: count(&group, |c| is_sev(c, Severity::Medium)),
                low: count(&group, |c| is_sev(c, Severity::Low)),
                patched: count(&group, |c| c.has_known_patch),
                unpatched: count(&group, |c| !c.has_known_patch),
                known_exploited: count(&group, |c| c.is_known_exploited),
                top_cves: top.into_iter().take(5).cloned().collect(),
            }
        })
        .filter(|g| g.total > 0)
        .collect();
    platform_groups.sort_by_key(|g| std::cmp::Reverse(g.total));

    // One bucket per UTC calendar day, starting at week_ago (7 buckets, as in TS).
    let mut daily_trend: Vec<TrendBucket> = (0..7)
        .map(|d| TrendBucket {
            date: (week_ago + chrono::Duration::days(d))
                .format("%Y-%m-%d")
                .to_string(),
            total: 0,
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
        })
        .collect();
    for c in cves {
        let day = c.published_date.split('T').next().unwrap_or("");
        if let Some(b) = daily_trend.iter_mut().find(|b| b.date == day) {
            b.total += 1;
            match c.severity {
                Some(Severity::Critical) => b.critical += 1,
                Some(Severity::High) => b.high += 1,
                Some(Severity::Medium) => b.medium += 1,
                Some(Severity::Low) => b.low += 1,
                None => {}
            }
        }
    }
    daily_trend.sort_by(|a, b| a.date.cmp(&b.date));

    WeeklyDigest {
        start_date: week_ago.format("%Y-%m-%d").to_string(),
        end_date: now.format("%Y-%m-%d").to_string(),
        total_cves: all.len() as i64,
        critical: count(&all, |c| is_sev(c, Severity::Critical)),
        high: count(&all, |c| is_sev(c, Severity::High)),
        patched: count(&all, |c| c.has_known_patch),
        known_exploited: count(&all, |c| c.is_known_exploited),
        platform_groups,
        daily_trend,
    }
}

// ─── Router ───────────────────────────────────────────────────────────────────

pub fn router() -> Router {
    Router::new()
        .route("/api/healthz", get(health))
        .route("/api/cves/weekly", get(weekly))
        .route("/api/cves/daily", get(daily))
        .route("/api/cves/kev", get(kev))
        .route("/api/cves/changes", get(changes))
        .route("/api/cves/search", get(search))
        .route("/api/cves/trend", get(trend))
        .route("/api/cves/summary", get(summary))
        .route("/api/cves/digest", get(digest))
        .route("/api/cves/{cveId}", get(cve_by_id))
        .route("/api/metrics", get(metrics))
        .merge(crate::patch_tuesday::router())
        .merge(crate::apple_patches::router())
}
