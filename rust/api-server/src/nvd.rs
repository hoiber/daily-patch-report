use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Deserialize;

use crate::cache::{cache, ttl};
use crate::config::config;
use crate::cve_org::{apply_cve_org, get_cve_org_records};
use crate::epss::{apply_epss, get_epss_scores};
use crate::http::client;
use crate::metrics;
use crate::models::{CveEntry, KevEntry, Platform};
use crate::platform::{detect_device_type, detect_platforms};
use crate::redhat::{apply_redhat_advisories, get_redhat_advisories};
use crate::severity::parse_severity;
use crate::url_safety::is_safe_http_url;

// ─── NVD wire types ───────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct NvdResponse {
    // NVD sends `totalResults`. Without the rename this silently defaulted to 0
    // and fetch_nvd_entries stopped after the first page.
    #[serde(rename = "totalResults", default)]
    pub total_results: i64,
    #[serde(default)]
    pub vulnerabilities: Vec<NvdItem>,
}

#[derive(Deserialize)]
pub struct NvdItem {
    pub cve: NvdCve,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NvdCve {
    pub id: String,
    #[serde(default)]
    pub published: String,
    #[serde(default)]
    pub last_modified: String,
    #[serde(default)]
    pub vuln_status: String,
    #[serde(default)]
    pub descriptions: Vec<LangValue>,
    #[serde(default)]
    pub metrics: NvdMetrics,
    #[serde(default)]
    pub references: Vec<NvdReference>,
    #[serde(default)]
    pub configurations: Vec<NvdConfiguration>,
    #[serde(default)]
    pub weaknesses: Vec<NvdWeakness>,
    #[serde(default)]
    pub affected: Vec<NvdAffected>,
}

#[derive(Deserialize)]
pub struct LangValue {
    pub lang: String,
    pub value: String,
}

#[derive(Deserialize, Default)]
pub struct NvdMetrics {
    #[serde(rename = "cvssMetricV31", default)]
    pub cvss_v31: Vec<CvssMetric>,
    #[serde(rename = "cvssMetricV30", default)]
    pub cvss_v30: Vec<CvssMetric>,
    #[serde(rename = "cvssMetricV40", default)]
    pub cvss_v40: Vec<CvssMetric>,
    #[serde(rename = "cvssMetricV2", default)]
    pub cvss_v2: Vec<CvssMetric>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CvssMetric {
    #[serde(default)]
    pub cvss_data: CvssData,
}

#[derive(Deserialize, Default, Clone)]
#[serde(rename_all = "camelCase")]
pub struct CvssData {
    #[serde(default)]
    pub base_score: Option<f64>,
    #[serde(default)]
    pub vector_string: Option<String>,
}

#[derive(Deserialize)]
pub struct NvdReference {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Deserialize)]
pub struct NvdConfiguration {
    #[serde(default)]
    pub nodes: Vec<NvdNode>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NvdNode {
    #[serde(default)]
    pub cpe_match: Vec<CpeMatch>,
}

#[derive(Deserialize)]
pub struct CpeMatch {
    #[serde(default)]
    pub criteria: String,
}

#[derive(Deserialize)]
pub struct NvdWeakness {
    #[serde(default)]
    pub description: Vec<WeaknessDesc>,
}

#[derive(Deserialize)]
pub struct WeaknessDesc {
    #[serde(default)]
    pub value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NvdAffected {
    #[serde(default)]
    pub affected_data: Vec<AffectedData>,
}

#[derive(Deserialize)]
pub struct AffectedData {
    #[serde(default)]
    pub vendor: String,
    #[serde(default)]
    pub product: String,
}

// ─── Time helpers ─────────────────────────────────────────────────────────────

pub fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

/// NVD expects dates like `2026-12-12T01:02:03.000` (millis truncated to .000, no Z).
pub fn nvd_date(ms: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .unwrap()
        .format("%Y-%m-%dT%H:%M:%S.000")
        .to_string()
}

/// Parse an ISO-ish timestamp (with or without trailing Z, with or without ms) to epoch millis.
pub fn to_millis(s: &str) -> i64 {
    use chrono::NaiveDateTime;
    // Truncate at fractional seconds / timezone suffix — second precision is plenty
    // for the 24h / 7-day windows this is used for.
    let t = s.split(['.', 'Z', '+']).next().unwrap_or(s);
    NaiveDateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%S")
        .map(|d| d.and_utc().timestamp_millis())
        .unwrap_or(0)
}

// ─── Constants ────────────────────────────────────────────────────────────────

const NVD_PAGE_SIZE: usize = 2000;
const NVD_MAX_PAGES: usize = 5;
const NVD_PUBLIC_GAP_MS: u64 = 6000;
const OLDER_UPDATES_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;
const WEEK_MS: i64 = 7 * 24 * 60 * 60 * 1000;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;
const WEEKLY_TTL_MS: u64 = 60 * 60 * 1000;
const DAILY_TTL_MS: u64 = 30 * 60 * 1000;
const STALE_RETRY_TTL_MS: u64 = 5 * 60 * 1000;

const PLACEHOLDER_VENDOR: &str = r"^(n/?a|unknown|unspecified)$";

// ─── NVD request plumbing ─────────────────────────────────────────────────────

async fn nvd_get(url: &str, timeout_ms: u64) -> Result<NvdResponse, String> {
    let mut req = client()
        .get(url)
        .header("User-Agent", "CVE-Daily-Report/1.0");
    if let Some(key) = &config().nvd_api_key {
        req = req.header("apiKey", key);
    }
    let res = tokio::time::timeout(Duration::from_millis(timeout_ms), req.send())
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| e.to_string())?;
    if !res.status().is_success() {
        return Err(format!("NVD fetch failed: {}", res.status()));
    }
    res.json().await.map_err(|e| e.to_string())
}

fn build_nvd_url(params: &[(&str, Option<&str>)], page: usize) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (k, v) in params {
        match v {
            Some(v) => parts.push(format!("{k}={v}")),
            None => parts.push((*k).to_string()),
        }
    }
    parts.push(format!("resultsPerPage={NVD_PAGE_SIZE}"));
    parts.push(format!("startIndex={}", page * NVD_PAGE_SIZE));
    format!("{}?{}", config().nvd_base, parts.join("&"))
}

static NEXT_NVD_SLOT: OnceLock<Mutex<Instant>> = OnceLock::new();

/// Holds the caller until its turn under the public rate limit. No-op with an API key.
async fn pace_nvd() {
    if config().nvd_api_key.is_some() {
        return;
    }
    let slot_lock = NEXT_NVD_SLOT.get_or_init(|| Mutex::new(Instant::now()));
    let now = Instant::now();
    let slot = {
        let mut guard = slot_lock.lock().unwrap();
        let s = if *guard < now { now } else { *guard };
        *guard = s + Duration::from_millis(NVD_PUBLIC_GAP_MS);
        s
    };
    if slot > now {
        tokio::time::sleep(slot - now).await;
    }
}

async fn fetch_nvd_entries(
    params: &[(&str, Option<&str>)],
    kev: &HashMap<String, KevEntry>,
) -> Result<Vec<CveEntry>, String> {
    let mut entries: Vec<CveEntry> = Vec::new();
    let mut total = i64::MAX;

    for page in 0..NVD_MAX_PAGES {
        if (page as i64) * NVD_PAGE_SIZE as i64 >= total {
            break;
        }
        let url = build_nvd_url(params, page);
        pace_nvd().await;
        let json = nvd_get(&url, 90000).await?;
        total = json.total_results;
        for item in &json.vulnerabilities {
            if item.cve.vuln_status != "Rejected" {
                entries.push(extract_from_nvd_item(item, kev));
            }
        }
    }
    Ok(entries)
}

fn dedupe_by_cve_id(entries: Vec<CveEntry>) -> Vec<CveEntry> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for e in entries {
        if seen.insert(e.cve_id.clone()) {
            out.push(e);
        }
    }
    out
}

// ─── NVD item → CveEntry ──────────────────────────────────────────────────────

fn extract_from_nvd_item(item: &NvdItem, kev_map: &HashMap<String, KevEntry>) -> CveEntry {
    let cve = &item.cve;
    let cve_id = cve.id.clone();

    let description = cve
        .descriptions
        .iter()
        .find(|d| d.lang == "en")
        .map(|d| d.value.clone())
        .unwrap_or_else(|| "No description available.".to_string());

    let metrics = &cve.metrics;
    let v31 = metrics.cvss_v31.first();
    let v30 = metrics.cvss_v30.first();
    let v40 = metrics.cvss_v40.first();
    let v2 = metrics.cvss_v2.first();

    let (cvss_score, cvss_vector) = if let Some(m) = v31 {
        (m.cvss_data.base_score, m.cvss_data.vector_string.clone())
    } else if let Some(m) = v30 {
        (m.cvss_data.base_score, m.cvss_data.vector_string.clone())
    } else if let Some(m) = v40 {
        (m.cvss_data.base_score, m.cvss_data.vector_string.clone())
    } else if let Some(m) = v2 {
        (m.cvss_data.base_score, m.cvss_data.vector_string.clone())
    } else {
        (None, None)
    };

    let severity = parse_severity(cvss_score);

    // References — detect patch/advisory URLs
    let patch_keywords = [
        "patch", "fix", "advisory", "update", "bulletin", "release", "security",
    ];
    let mut references: Vec<String> = Vec::new();
    let mut patch_urls: Vec<String> = Vec::new();
    let mut seen_refs = HashSet::new();
    for r in &cve.references {
        if !is_safe_http_url(Some(&r.url)) || seen_refs.contains(&r.url) {
            continue;
        }
        seen_refs.insert(r.url.clone());
        references.push(r.url.clone());
        let tags_patch = r.tags.iter().any(|t| t.to_lowercase().contains("patch"));
        let tags_advisory = r
            .tags
            .iter()
            .any(|t| t.to_lowercase().contains("vendor advisory"));
        let url_lower = r.url.to_lowercase();
        if tags_patch || tags_advisory || patch_keywords.iter().any(|kw| url_lower.contains(kw)) {
            patch_urls.push(r.url.clone());
        }
    }

    let has_known_patch = !patch_urls.is_empty();

    // Affected products + CPE strings
    let mut affected_products: Vec<String> = Vec::new();
    let mut cpe_strings: Vec<String> = Vec::new();
    let mut seen_products = HashSet::new();
    for config in &cve.configurations {
        for node in &config.nodes {
            for m in &node.cpe_match {
                if !m.criteria.is_empty() {
                    cpe_strings.push(m.criteria.clone());
                }
                let parts: Vec<&str> = m.criteria.split(':').collect();
                if parts.len() >= 5 {
                    let label = format!("{}/{}", parts[3], parts[4]);
                    if seen_products.insert(label.clone()) {
                        affected_products.push(label);
                    }
                }
            }
        }
    }

    // Fall back to the CNA-supplied `affected` block when no CPEs yet.
    if affected_products.is_empty() {
        let placeholder = regex::Regex::new(PLACEHOLDER_VENDOR).unwrap();
        for item in &cve.affected {
            for data in &item.affected_data {
                if data.vendor.is_empty()
                    || data.product.is_empty()
                    || placeholder.is_match(&data.vendor)
                {
                    continue;
                }
                let label = format!("{}/{}", data.vendor, data.product);
                if seen_products.insert(label.clone()) {
                    affected_products.push(label);
                }
            }
        }
    }

    let vendor = affected_products
        .first()
        .map(|p| p.split('/').next().unwrap_or("").to_string());

    let platforms = detect_platforms(&cpe_strings, &description);
    let device_type = detect_device_type(&cpe_strings, &description);

    let mut cwe_ids: Vec<String> = Vec::new();
    for weakness in &cve.weaknesses {
        for desc in &weakness.description {
            if !desc.value.is_empty()
                && desc.value != "NVD-CWE-Other"
                && desc.value != "NVD-CWE-noinfo"
            {
                cwe_ids.push(desc.value.clone());
            }
        }
    }

    CveEntry {
        cve_id,
        description,
        published_date: cve.published.clone(),
        last_modified_date: cve.last_modified.clone(),
        severity,
        cvss_score,
        cvss_vector,
        epss_score: None,
        epss_percentile: None,
        ssvc_exploitation: None,
        ssvc_automatable: None,
        ssvc_technical_impact: None,
        has_known_patch,
        is_known_exploited: kev_map.contains_key(&cve.id),
        affected_products: affected_products.into_iter().take(10).collect(),
        patch_urls: patch_urls.into_iter().take(5).collect(),
        references: references.into_iter().take(10).collect(),
        vendor,
        cwe_ids,
        platforms,
        device_type,
    }
}

// ─── Enrichment ───────────────────────────────────────────────────────────────

fn enrichment_rank(e: &CveEntry) -> u8 {
    if e.is_known_exploited {
        return 0;
    }
    match e.severity {
        Some(crate::severity::Severity::Critical) => 1,
        Some(crate::severity::Severity::High) => 2,
        Some(crate::severity::Severity::Medium) => 4,
        Some(crate::severity::Severity::Low) => 5,
        None => 3,
    }
}

async fn enrich_entries(mut entries: Vec<CveEntry>) -> Vec<CveEntry> {
    let mut prioritised = entries.clone();
    prioritised.sort_by_key(enrichment_rank);
    let ids: Vec<String> = prioritised.iter().map(|e| e.cve_id.clone()).collect();

    let org = get_cve_org_records(&ids).await;
    apply_cve_org(&mut entries, &org);

    let unpatched: Vec<String> = entries
        .iter()
        .filter(|e| !e.has_known_patch)
        .map(|e| e.cve_id.clone())
        .collect();
    let advisories = get_redhat_advisories(&unpatched).await;
    apply_redhat_advisories(&mut entries, &advisories);

    let epss_ids: Vec<String> = entries.iter().map(|e| e.cve_id.clone()).collect();
    let scores = get_epss_scores(&epss_ids).await;
    apply_epss(&mut entries, &scores);

    entries
}

// ─── Weekly / daily / older updates ───────────────────────────────────────────

static LAST_GOOD_WEEKLY: OnceLock<Mutex<Option<Vec<CveEntry>>>> = OnceLock::new();

fn last_good_weekly() -> &'static Mutex<Option<Vec<CveEntry>>> {
    LAST_GOOD_WEEKLY.get_or_init(|| Mutex::new(None))
}

async fn fetch_older_updates(
    kev: &HashMap<String, KevEntry>,
    now: i64,
    week_ago: i64,
) -> Vec<CveEntry> {
    let week_ago_s = nvd_date(week_ago);
    let now_s = nvd_date(now);
    let mod_start = nvd_date(now - OLDER_UPDATES_WINDOW_MS);

    let queries: [Vec<(&str, Option<&str>)>; 2] = [
        vec![
            ("hasKev", None),
            ("kevStartDate", Some(week_ago_s.as_str())),
            ("kevEndDate", Some(now_s.as_str())),
        ],
        vec![
            ("lastModStartDate", Some(mod_start.as_str())),
            ("lastModEndDate", Some(now_s.as_str())),
        ],
    ];

    let mut found: Vec<CveEntry> = Vec::new();
    for params in queries {
        match fetch_nvd_entries(&params, kev).await {
            Ok(v) => found.extend(v),
            Err(e) => {
                tracing::warn!("NVD older-updates fetch failed; continuing without them: {e}")
            }
        }
    }
    dedupe_by_cve_id(found)
        .into_iter()
        .filter(|e| to_millis(&e.published_date) < week_ago)
        .collect()
}

async fn do_weekly_fetch(kev: &HashMap<String, KevEntry>) -> Result<Vec<CveEntry>, String> {
    let now = now_millis();
    let week_ago = now - WEEK_MS;
    let pub_start = nvd_date(week_ago);
    let pub_end = nvd_date(now);

    let weekly = dedupe_by_cve_id(
        fetch_nvd_entries(
            &[
                ("pubStartDate", Some(pub_start.as_str())),
                ("pubEndDate", Some(pub_end.as_str())),
            ],
            kev,
        )
        .await?,
    );

    let weekly_ids: HashSet<String> = weekly.iter().map(|e| e.cve_id.clone()).collect();
    let older: Vec<CveEntry> = fetch_older_updates(kev, now, week_ago)
        .await
        .into_iter()
        .filter(|e| !weekly_ids.contains(&e.cve_id))
        .collect();

    let weekly_len = weekly.len();
    let mut all = weekly;
    all.extend(older);

    let enriched = enrich_entries(all).await;
    let result: Vec<CveEntry> = enriched[..weekly_len].to_vec();

    cache()
        .weekly
        .lock()
        .unwrap()
        .replace(crate::cache::Cached {
            value: result.clone(),
            expires_at: ttl(WEEKLY_TTL_MS),
        });
    cache().daily.lock().unwrap().take();
    *last_good_weekly().lock().unwrap() = Some(result.clone());
    metrics::record_fetch_success("weekly");

    // Best-effort persistence + alerts (fire-and-forget), over the full weekly+older list.
    // Both borrow the same entries, so share them via an Arc to avoid a deep clone.
    let enriched = std::sync::Arc::new(enriched);
    tokio::spawn({
        let e = std::sync::Arc::clone(&enriched);
        async move { crate::cve_store::save_cve_snapshots(&e).await }
    });
    tokio::spawn({
        let e = std::sync::Arc::clone(&enriched);
        async move { crate::alerts::notify_alerts(&e).await }
    });

    Ok(result)
}

// Deduplicate concurrent fetches: if a fetch is already in-flight, all callers await the
// same result instead of starting duplicate NVD requests (the DoS defence from cves.ts).
type WeeklyResult = Result<Vec<CveEntry>, String>;
type WeeklySender = tokio::sync::broadcast::Sender<WeeklyResult>;

static WEEKLY_IN_FLIGHT: OnceLock<tokio::sync::Mutex<Option<WeeklySender>>> = OnceLock::new();

fn weekly_in_flight() -> &'static tokio::sync::Mutex<Option<WeeklySender>> {
    WEEKLY_IN_FLIGHT.get_or_init(|| tokio::sync::Mutex::new(None))
}

/// Weekly CVE list (7 days), enriched. Cached 1h.
pub async fn fetch_weekly_cves(
    kev: &HashMap<String, KevEntry>,
    force: bool,
) -> Result<Vec<CveEntry>, String> {
    if !force {
        if let Some(c) = cache().weekly.lock().unwrap().as_ref() {
            if c.fresh() {
                return Ok(c.value.clone());
            }
        }
    }

    // Join an in-flight fetch if one is running.
    {
        let guard = weekly_in_flight().lock().await;
        if let Some(tx) = guard.as_ref() {
            let mut rx = tx.subscribe();
            drop(guard);
            return match rx.recv().await {
                Ok(Ok(v)) => Ok(v),
                Ok(Err(e)) => Err(e),
                Err(_) => Err("weekly fetch cancelled".to_string()),
            };
        }
    }

    // We're the leader: broadcast the result to any concurrent callers.
    let (tx, _) = tokio::sync::broadcast::channel(1);
    *weekly_in_flight().lock().await = Some(tx.clone());

    let result = match do_weekly_fetch(kev).await {
        Ok(v) => Ok(v),
        Err(e) => {
            metrics::record_fetch_error("weekly", &e);
            if let Some(last) = last_good_weekly().lock().unwrap().clone() {
                tracing::warn!("Weekly CVE fetch failed; serving the last complete dataset: {e}");
                cache()
                    .weekly
                    .lock()
                    .unwrap()
                    .replace(crate::cache::Cached {
                        value: last.clone(),
                        expires_at: ttl(STALE_RETRY_TTL_MS),
                    });
                Ok(last)
            } else {
                Err(e)
            }
        }
    };

    let _ = tx.send(result.clone());
    *weekly_in_flight().lock().await = None;
    result
}

/// Daily list = weekly filtered to the last 24h. Derived from the weekly cache.
pub async fn fetch_daily_cves(kev: &HashMap<String, KevEntry>) -> Result<Vec<CveEntry>, String> {
    if let Some(c) = cache().daily.lock().unwrap().as_ref() {
        if c.fresh() {
            return Ok(c.value.clone());
        }
    }

    let weekly = fetch_weekly_cves(kev, false).await?;
    let cutoff = now_millis() - DAY_MS;
    let entries: Vec<CveEntry> = weekly
        .into_iter()
        .filter(|c| to_millis(&c.published_date) >= cutoff)
        .collect();

    cache().daily.lock().unwrap().replace(crate::cache::Cached {
        value: entries.clone(),
        expires_at: ttl(DAILY_TTL_MS),
    });
    metrics::record_fetch_success("daily");
    Ok(entries)
}

// ─── Sort helper (patched first, then severity, then CVSS desc) ──────────────

pub fn severity_order(s: Option<crate::severity::Severity>) -> u8 {
    match s {
        Some(crate::severity::Severity::Critical) => 0,
        Some(crate::severity::Severity::High) => 1,
        Some(crate::severity::Severity::Medium) => 2,
        Some(crate::severity::Severity::Low) => 3,
        None => 4,
    }
}

pub fn sort_weekly(cves: &mut [CveEntry]) {
    cves.sort_by(|a, b| {
        if a.has_known_patch != b.has_known_patch {
            return if a.has_known_patch {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Greater
            };
        }
        let sa = severity_order(a.severity);
        let sb = severity_order(b.severity);
        if sa != sb {
            return sa.cmp(&sb);
        }
        (b.cvss_score.unwrap_or(0.0))
            .partial_cmp(&a.cvss_score.unwrap_or(0.0))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
}

/// Fetch a single CVE by ID directly from NVD (used by the detail route fallback).
pub async fn fetch_cve_by_id(
    cve_id: &str,
    kev: &HashMap<String, KevEntry>,
) -> Result<Option<CveEntry>, String> {
    let url = format!("{}?cveId={cve_id}", config().nvd_base);
    let json = nvd_get(&url, 15000).await?;
    let Some(item) = json.vulnerabilities.first() else {
        return Ok(None);
    };
    let entry = extract_from_nvd_item(item, kev);
    let enriched = enrich_entries(vec![entry]).await;
    Ok(enriched.into_iter().next())
}

// ─── Background refresh / warm-up (mirrors index.ts) ──────────────────────────

/// Live NVD refresh. Always forces a real fetch — see cves.ts `refreshCveCache`.
pub async fn refresh_cve_cache() {
    match crate::kev::fetch_kev_catalog().await {
        Ok(kev) => {
            if let Err(e) = fetch_weekly_cves(&kev, true).await {
                tracing::warn!(
                    "Background weekly cache refresh failed (will retry next interval): {e}"
                );
            }
        }
        Err(e) => {
            tracing::warn!("Background weekly cache refresh failed: {e}");
        }
    }
}

/// One-time cold-start warmup — call after the server starts. Warms the in-memory cache from
/// the last-persisted Postgres snapshot (and seeds the alert baseline) before the live refresh.
pub async fn warm_weekly_cache() {
    if let Some(snapshot) = crate::cve_store::load_cve_snapshots().await {
        if !snapshot.is_empty() {
            let week_ago = now_millis() - WEEK_MS;
            let in_window: Vec<CveEntry> = snapshot
                .iter()
                .filter(|c| to_millis(&c.published_date) >= week_ago)
                .cloned()
                .collect();
            let ids: Vec<String> = in_window.iter().map(|c| c.cve_id.clone()).collect();
            let scores = crate::epss::get_epss_scores(&ids).await;
            let mut recent = in_window;
            crate::epss::apply_epss(&mut recent, &scores);
            cache()
                .weekly
                .lock()
                .unwrap()
                .replace(crate::cache::Cached {
                    value: recent.clone(),
                    expires_at: ttl(WEEKLY_TTL_MS),
                });
            *last_good_weekly().lock().unwrap() = Some(recent);
            crate::alerts::seed_alert_baseline(&snapshot);
        }
    }
    refresh_cve_cache().await;
}

// Silence unused-import warning for Platform (re-exported for parity with the TS module).
#[allow(unused)]
fn _platform_type(_: Platform) {}

#[cfg(test)]
mod response_tests {
    use super::*;

    #[test]
    fn nvd_response_reads_camel_case_total_results() {
        // Without the rename, totalResults defaulted to 0 and paging stopped after page one.
        let r: NvdResponse = serde_json::from_str(
            r#"{"resultsPerPage":2000,"startIndex":0,"totalResults":4555,"vulnerabilities":[]}"#,
        )
        .unwrap();
        assert_eq!(r.total_results, 4555);
    }
}
