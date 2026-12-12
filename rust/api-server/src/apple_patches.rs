//! Apple iOS/macOS patch data, proxied from the separate ios-security-vulnerability-formatter
//! service. Ported from artifacts/api-server/src/routes/apple-patches.ts.
//!
//! Postgres persistence (apple-store) is Phase 4 — the store functions are stubbed to the
//! "no DB configured" behaviour, so the in-memory "current" cache is the source of truth and
//! reads never trigger an upstream fetch on their own (mirroring the TS design).

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use axum::extract::Path;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::http::client;
use crate::metrics;
use crate::models::ErrorResponse;

const IOS: &str = "ios";
const MACOS: &str = "macos";
const VALID_PLATFORMS: [&str; 2] = [IOS, MACOS];

// ─── Types (mirror openapi.yaml Apple* schemas) ───────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppleRelease {
    pub version: Option<String>,
    pub update_name: Option<String>,
    pub release_date: String,
    pub cve_count: i64,
    pub security_info_url: Option<String>,
    pub actively_exploited: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplePlatformDigest {
    pub platform: String,
    pub releases_found: i64,
    pub will_combine: bool,
    pub releases: Vec<AppleRelease>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplePatchesResult {
    pub platforms: Vec<ApplePlatformDigest>,
    pub fetched_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppleCve {
    pub cve_id: String,
    pub description: Option<String>,
    pub actively_exploited: bool,
    pub version_note: Option<String>,
    pub nvd_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppleCvesResult {
    pub cves: Vec<AppleCve>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppleReleaseHistoryEntry {
    pub platform: String,
    pub version: String,
    pub update_name: Option<String>,
    pub release_date: String,
    pub cve_count: i64,
    pub security_info_url: Option<String>,
    pub actively_exploited: bool,
    pub first_seen_at: String,
    pub last_seen_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppleHistoryResult {
    pub history: Vec<AppleReleaseHistoryEntry>,
}

// Upstream (ios-security-vulnerability-formatter) response shape.
#[derive(Deserialize)]
struct UpstreamPreviewResponse {
    releases_found: i64,
    will_combine: bool,
    #[serde(default)]
    releases: Vec<UpstreamPreviewRelease>,
}

#[derive(Deserialize)]
struct UpstreamPreviewRelease {
    version: Option<String>,
    update_name: Option<String>,
    release_date: String,
    cve_count: i64,
    security_info_url: Option<String>,
    actively_exploited: bool,
}

// ─── In-memory "current" cache (updated only by refresh_apple_patches) ────────

static CURRENT_SNAPSHOT: OnceLock<Mutex<Option<ApplePatchesResult>>> = OnceLock::new();
type PlatformCveMap = HashMap<String, HashMap<String, Vec<AppleCve>>>;
static CURRENT_CVES: OnceLock<Mutex<PlatformCveMap>> = OnceLock::new();
static WARMUP_IN_FLIGHT: OnceLock<tokio::sync::Mutex<Option<tokio::sync::broadcast::Sender<()>>>> =
    OnceLock::new();
static LAST_MANUAL_REFRESH: OnceLock<Mutex<i64>> = OnceLock::new();

const MANUAL_REFRESH_COOLDOWN_MS: i64 = 5 * 60 * 1000;

fn current_snapshot() -> &'static Mutex<Option<ApplePatchesResult>> {
    CURRENT_SNAPSHOT.get_or_init(|| Mutex::new(None))
}

fn current_cves() -> &'static Mutex<PlatformCveMap> {
    CURRENT_CVES.get_or_init(|| Mutex::new(HashMap::new()))
}

// ─── Persistence (delegated to apple_store; no-ops without Postgres) ───────────

use crate::apple_store::{
    load_apple_release_cves, load_apple_release_history, load_latest_apple_releases,
    save_apple_release,
};

// ─── Upstream fetch ────────────────────────────────────────────────────────────

fn apple_credentials() -> Result<(String, String), String> {
    let base = std::env::var("APPLE_VULN_API_URL")
        .ok()
        .filter(|s| !s.is_empty());
    let key = std::env::var("APPLE_VULN_API_KEY")
        .ok()
        .filter(|s| !s.is_empty());
    match (base, key) {
        (Some(b), Some(k)) => Ok((b, k)),
        _ => Err("APPLE_VULN_API_URL / APPLE_VULN_API_KEY not configured".to_string()),
    }
}

async fn fetch_platform_digest(platform: &str) -> Result<ApplePlatformDigest, String> {
    let (base, key) = apple_credentials()?;
    let url = format!("{base}/api/preview/{platform}");
    let res = tokio::time::timeout(
        Duration::from_millis(15000),
        client()
            .get(&url)
            .header("X-API-Key", key)
            .header("Accept", "application/json")
            .send(),
    )
    .await
    .map_err(|_| "timeout".to_string())?
    .map_err(|e| e.to_string())?;
    if !res.status().is_success() {
        return Err(format!(
            "Apple vuln formatter preview/{platform} failed: {}",
            res.status()
        ));
    }
    let json: UpstreamPreviewResponse = res.json().await.map_err(|e| e.to_string())?;
    Ok(ApplePlatformDigest {
        platform: platform.to_string(),
        releases_found: json.releases_found,
        will_combine: json.will_combine,
        releases: json
            .releases
            .into_iter()
            .map(|r| AppleRelease {
                version: r.version,
                update_name: r.update_name,
                release_date: r.release_date,
                cve_count: r.cve_count,
                security_info_url: r.security_info_url,
                actively_exploited: r.actively_exploited,
            })
            .collect(),
    })
}

async fn fetch_platform_report_html(platform: &str) -> Result<String, String> {
    let (base, key) = apple_credentials()?;
    let url = format!("{base}/api/report/{platform}");
    let res = tokio::time::timeout(
        Duration::from_millis(30000),
        client()
            .get(&url)
            .header("X-API-Key", key)
            .header("Accept", "text/html")
            .send(),
    )
    .await
    .map_err(|_| "timeout".to_string())?
    .map_err(|e| e.to_string())?;
    if !res.status().is_success() {
        return Err(format!(
            "Apple vuln formatter report/{platform} failed: {}",
            res.status()
        ));
    }
    res.text().await.map_err(|e| e.to_string())
}

fn strip_html_tags(s: &str) -> String {
    Regex::new(r"<[^>]+>")
        .unwrap()
        .replace_all(s, "")
        .trim()
        .to_string()
}

// Matches each risk-detail entry in the report's "Risk to your business" block.
// The TS original uses a backreference (\1) and lookahead (?=...); the Rust `regex`
// crate supports neither, so the anchor text is matched with a plain CVE pattern
// (the source format guarantees href and text agree) and the description terminator
// is consumed rather than asserted.
const CVE_ENTRY_RE: &str = r#"<a href='https://nvd\.nist\.gov/vuln/detail/(CVE-\d{4}-\d+)'[^>]*>CVE-\d{4}-\d+</a>((?:\s*<span[^>]*>\[[^\]]*\]</span>)*)\s*:?\s*([\s\S]*?)(?:<br><br>|$)"#;

pub fn parse_cves_from_report_html(html: &str) -> Vec<AppleCve> {
    let re = Regex::new(CVE_ENTRY_RE).unwrap();
    let version_re = Regex::new(r"(?i)\[([^\]]+?)\s+only\]").unwrap();
    let mut cves = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for cap in re.captures_iter(html) {
        let cve_id = cap.get(1).unwrap().as_str().to_string();
        if seen.contains(&cve_id) {
            continue;
        }
        seen.insert(cve_id.clone());
        let spans = cap.get(2).unwrap().as_str();
        let description = strip_html_tags(cap.get(3).unwrap().as_str());
        let version_note = version_re
            .captures(spans)
            .map(|m| m.get(1).unwrap().as_str().to_string());
        cves.push(AppleCve {
            cve_id: cve_id.clone(),
            description: if description.is_empty() {
                None
            } else {
                Some(description)
            },
            actively_exploited: spans.to_uppercase().contains("ACTIVELY EXPLOITED"),
            version_note,
            nvd_url: format!("https://nvd.nist.gov/vuln/detail/{cve_id}"),
        });
    }
    cves
}

async fn fetch_platform_cves(platform: &str) -> Result<Vec<AppleCve>, String> {
    let html = fetch_platform_report_html(platform).await?;
    Ok(parse_cves_from_report_html(&html))
}

/// Splits a flat, combined CVE list back out per release (willCombine). A CVE carries a
/// versionNote only when restricted to an older release in the group; unrestricted CVEs apply
/// to the newest (primary) release.
fn split_cves_by_release(
    releases: &[AppleRelease],
    cves: &[AppleCve],
) -> HashMap<String, Vec<AppleCve>> {
    let mut buckets: HashMap<String, Vec<AppleCve>> = HashMap::new();
    for release in releases {
        if let Some(v) = &release.version {
            buckets.insert(v.clone(), Vec::new());
        }
    }
    let primary = releases.first();
    for cve in cves {
        let target = cve
            .version_note
            .as_deref()
            .and_then(|note| {
                releases
                    .iter()
                    .find(|r| release_matches_version_note(r, note))
            })
            .or(primary);
        if let Some(version) = target.and_then(|r| r.version.as_ref()) {
            if let Some(bucket) = buckets.get_mut(version) {
                bucket.push(cve.clone());
            }
        }
    }
    buckets
}

fn release_matches_version_note(release: &AppleRelease, note: &str) -> bool {
    let note_lower = note.to_lowercase();
    let version_lower = release.version.as_deref().map(str::to_lowercase);
    let update_lower = release.update_name.as_deref().map(str::to_lowercase);
    (version_lower
        .as_ref()
        .is_some_and(|v| note_lower.contains(v) || v.contains(&note_lower)))
        || (update_lower
            .as_ref()
            .is_some_and(|u| u.contains(&note_lower)))
}

// ─── Refresh (live fetch, persisted + swapped into the in-memory cache) ───────

async fn refresh_platform(
    platform: &str,
) -> Result<(ApplePlatformDigest, HashMap<String, Vec<AppleCve>>), String> {
    let digest = fetch_platform_digest(platform).await?;
    let cves = fetch_platform_cves(platform).await?;
    let cves_by_version = split_cves_by_release(&digest.releases, &cves);
    for release in &digest.releases {
        save_apple_release(
            platform,
            release,
            cves_by_version
                .get(release.version.as_deref().unwrap_or(""))
                .unwrap_or(&Vec::new()),
        )
        .await;
    }
    Ok((digest, cves_by_version))
}

pub async fn refresh_apple_patches() -> Result<ApplePatchesResult, String> {
    let (ios, macos) = tokio::try_join!(refresh_platform(IOS), refresh_platform(MACOS))?;

    let result = ApplePatchesResult {
        platforms: vec![ios.0, macos.0],
        fetched_at: chrono::Utc::now().to_rfc3339(),
    };

    let mut cves = current_cves().lock().unwrap();
    cves.clear();
    cves.insert(IOS.to_string(), ios.1);
    cves.insert(MACOS.to_string(), macos.1);
    *current_snapshot().lock().unwrap() = Some(result.clone());

    metrics::record_fetch_success("applePatches");
    Ok(result)
}

/// Cold-start / DB-empty fallback: ensures there's *something* to serve before the first run.
async fn ensure_warm() {
    if current_snapshot().lock().unwrap().is_some() {
        return;
    }
    // Single-flight the warmup fetch.
    let (tx, _) = tokio::sync::broadcast::channel(1);
    {
        let mut guard = WARMUP_IN_FLIGHT
            .get_or_init(|| tokio::sync::Mutex::new(None))
            .lock()
            .await;
        if let Some(existing) = guard.as_ref() {
            let mut rx = existing.subscribe();
            drop(guard);
            let _ = rx.recv().await;
            return;
        }
        *guard = Some(tx.clone());
    }
    let _ = refresh_apple_patches().await;
    let _ = tx.send(());
    *WARMUP_IN_FLIGHT
        .get_or_init(|| tokio::sync::Mutex::new(None))
        .lock()
        .await = None;
}

/// One-time cold-start warmup. Without Postgres this just ensures a live fetch happens.
pub async fn warm_apple_patches() {
    let latest = load_latest_apple_releases().await;
    let mut platforms = Vec::new();
    let mut newest_last_seen_at = 0i64;

    for platform in VALID_PLATFORMS {
        if let Some(Some((entry, cves))) = latest.get(platform) {
            let mut cves_by_version: HashMap<String, Vec<AppleCve>> = HashMap::new();
            cves_by_version.insert(entry.version.clone(), cves.clone());
            current_cves()
                .lock()
                .unwrap()
                .insert(platform.to_string(), cves_by_version);
            newest_last_seen_at =
                newest_last_seen_at.max(entry.last_seen_at.parse::<i64>().unwrap_or(0));
            platforms.push(ApplePlatformDigest {
                platform: platform.to_string(),
                releases_found: 1,
                will_combine: false,
                releases: vec![AppleRelease {
                    version: Some(entry.version.clone()),
                    update_name: entry.update_name.clone(),
                    release_date: entry.release_date.clone(),
                    cve_count: entry.cve_count,
                    security_info_url: entry.security_info_url.clone(),
                    actively_exploited: entry.actively_exploited,
                }],
            });
        }
    }

    if !platforms.is_empty() {
        *current_snapshot().lock().unwrap() = Some(ApplePatchesResult {
            platforms,
            fetched_at: chrono::DateTime::<chrono::Utc>::from_timestamp_millis(newest_last_seen_at)
                .map(|d| d.to_rfc3339())
                .unwrap_or_default(),
        });
    }

    // No persisted data (or long-stale) → catch up now.
    const STALE_MS: i64 = 20 * 60 * 60 * 1000;
    let now = crate::nvd::now_millis();
    if newest_last_seen_at == 0 || now - newest_last_seen_at > STALE_MS {
        let _ = refresh_apple_patches().await;
    }
}

// ─── Daily schedule (07:00 AEST = 21:00 UTC, fixed UTC+10) ─────────────────────

fn ms_until_next_daily_fetch() -> i64 {
    let now = chrono::Utc::now();
    let today_target = now.date_naive().and_hms_opt(21, 0, 0).unwrap().and_utc();
    let next = if today_target <= now {
        today_target + chrono::Duration::days(1)
    } else {
        today_target
    };
    (next - now).num_milliseconds()
}

pub fn schedule_apple_daily_fetch() {
    let delay = ms_until_next_daily_fetch().max(0) as u64;
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(delay)).await;
        loop {
            let _ = refresh_apple_patches().await;
            tokio::time::sleep(Duration::from_secs(24 * 60 * 60)).await;
        }
    });
}

// ─── Routes ───────────────────────────────────────────────────────────────────

type AppleResult<T> = Result<Json<T>, (StatusCode, Json<ErrorResponse>)>;

fn apple_bad_request(msg: &str) -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::BAD_REQUEST,
        Json(ErrorResponse {
            error: msg.to_string(),
        }),
    )
}

fn apple_upstream(msg: &str) -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::BAD_GATEWAY,
        Json(ErrorResponse {
            error: msg.to_string(),
        }),
    )
}

async fn patches() -> AppleResult<ApplePatchesResult> {
    ensure_warm().await;
    let snapshot = current_snapshot().lock().unwrap().clone();
    Ok(Json(snapshot.unwrap_or(ApplePatchesResult {
        platforms: vec![],
        fetched_at: chrono::Utc::now().to_rfc3339(),
    })))
}

async fn cves_by_version(
    Path((platform, version)): Path<(String, String)>,
) -> AppleResult<AppleCvesResult> {
    if !VALID_PLATFORMS.contains(&platform.as_str()) {
        return Err(apple_bad_request("platform must be 'ios' or 'macos'"));
    }
    if version.is_empty() {
        return Err(apple_bad_request("version is required"));
    }
    ensure_warm().await;

    // Persisted per-version detail covers any version we've ever fetched (Postgres stub → None).
    if let Some(stored) = load_apple_release_cves(&platform, &version).await {
        return Ok(Json(AppleCvesResult { cves: stored }));
    }

    let cves = current_cves().lock().unwrap();
    let platform_cves = cves.get(&platform);
    let result = platform_cves
        .and_then(|m| m.get(&version))
        .cloned()
        .unwrap_or_default();
    Ok(Json(AppleCvesResult { cves: result }))
}

async fn history(Path(platform): Path<String>) -> AppleResult<AppleHistoryResult> {
    if !VALID_PLATFORMS.contains(&platform.as_str()) {
        return Err(apple_bad_request("platform must be 'ios' or 'macos'"));
    }
    let history = load_apple_release_history(&platform, 50).await;
    Ok(Json(AppleHistoryResult { history }))
}

async fn refresh_manual() -> AppleResult<ApplePatchesResult> {
    let now = crate::nvd::now_millis();
    // Scope the std::sync::MutexGuard so it's dropped before the `.await` below —
    // the guard is not `Send`, and axum requires the handler future to be `Send`.
    {
        let last = LAST_MANUAL_REFRESH.get_or_init(|| Mutex::new(0));
        let mut last_guard = last.lock().unwrap();
        let since_last = now - *last_guard;
        if since_last < MANUAL_REFRESH_COOLDOWN_MS {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                Json(ErrorResponse {
                    error: "Refreshed too recently".to_string(),
                }),
            ));
        }
        *last_guard = now;
    }

    match refresh_apple_patches().await {
        Ok(r) => Ok(Json(r)),
        Err(e) => {
            tracing::error!(error = %e, "Manual Apple patch refresh failed");
            Err(apple_upstream("Failed to refresh Apple patch data"))
        }
    }
}

pub fn router() -> Router {
    Router::new()
        .route("/api/apple/patches", get(patches))
        .route("/api/apple/cves/{platform}/{version}", get(cves_by_version))
        .route("/api/apple/history/{platform}", get(history))
        .route("/api/apple/refresh", get(refresh_manual))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cves_from_report_html() {
        let html = r#"
            <a href='https://nvd.nist.gov/vuln/detail/CVE-2026-1234' class='x'>CVE-2026-1234</a>
            <span class='flag'>[ACTIVELY EXPLOITED]</span><span class='ver'>[iOS 18.7.3 only]</span>: Some impact text<br><br>
            <a href='https://nvd.nist.gov/vuln/detail/CVE-2026-9999'>CVE-2026-9999</a>: Plain description<br><br>
        "#;
        let cves = parse_cves_from_report_html(html);
        assert_eq!(cves.len(), 2);

        assert_eq!(cves[0].cve_id, "CVE-2026-1234");
        assert!(cves[0].actively_exploited);
        assert_eq!(cves[0].version_note.as_deref(), Some("iOS 18.7.3"));
        assert_eq!(cves[0].description.as_deref(), Some("Some impact text"));
        assert_eq!(
            cves[0].nvd_url,
            "https://nvd.nist.gov/vuln/detail/CVE-2026-1234"
        );

        assert_eq!(cves[1].cve_id, "CVE-2026-9999");
        assert!(!cves[1].actively_exploited);
        assert!(cves[1].version_note.is_none());
        assert_eq!(cves[1].description.as_deref(), Some("Plain description"));
    }

    #[test]
    fn release_matches_version_note_both_directions() {
        let r = AppleRelease {
            version: Some("iOS 26.7".to_string()),
            update_name: Some("iOS 26.7 Update".to_string()),
            release_date: "2026-12-10".to_string(),
            cve_count: 1,
            security_info_url: None,
            actively_exploited: false,
        };
        assert!(release_matches_version_note(&r, "iOS 26.7"));
        assert!(release_matches_version_note(&r, "ios 26.7"));
        assert!(release_matches_version_note(&r, "iOS 26.7 only"));
        assert!(!release_matches_version_note(&r, "iOS 18.7.3"));
    }

    #[test]
    fn split_cves_by_release_routes_unrestricted_to_primary() {
        let releases = vec![
            AppleRelease {
                version: Some("iOS 26.7".to_string()),
                update_name: None,
                release_date: "2026-12-10".to_string(),
                cve_count: 2,
                security_info_url: None,
                actively_exploited: false,
            },
            AppleRelease {
                version: Some("iOS 18.7.3".to_string()),
                update_name: None,
                release_date: "2026-12-10".to_string(),
                cve_count: 1,
                security_info_url: None,
                actively_exploited: false,
            },
        ];
        let cves = vec![
            AppleCve {
                cve_id: "CVE-2026-0001".to_string(),
                description: None,
                actively_exploited: false,
                version_note: None, // unrestricted → primary
                nvd_url: "".to_string(),
            },
            AppleCve {
                cve_id: "CVE-2026-0002".to_string(),
                description: None,
                actively_exploited: false,
                version_note: Some("iOS 18.7.3".to_string()),
                nvd_url: "".to_string(),
            },
        ];
        let buckets = split_cves_by_release(&releases, &cves);
        assert_eq!(buckets.get("iOS 26.7").unwrap().len(), 1);
        assert_eq!(buckets.get("iOS 26.7").unwrap()[0].cve_id, "CVE-2026-0001");
        assert_eq!(buckets.get("iOS 18.7.3").unwrap().len(), 1);
        assert_eq!(
            buckets.get("iOS 18.7.3").unwrap()[0].cve_id,
            "CVE-2026-0002"
        );
    }

    #[test]
    fn next_daily_fetch_is_within_a_day() {
        let ms = ms_until_next_daily_fetch();
        assert!(ms > 0, "must be in the future, got {ms}");
        assert!(ms <= 24 * 60 * 60 * 1000, "must be within a day, got {ms}");
    }
}
