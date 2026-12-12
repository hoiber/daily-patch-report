//! Webhook alerts, evaluated after each weekly refresh. Each event fires at most once
//! per CVE. Ported from artifacts/api-server/src/lib/alerts.ts.
//!
//! Config (all optional; alerts are off unless ALERT_WEBHOOK_URL is set) is read fresh
//! from the environment on every call — mirroring the TS `config()` — so the env vars
//! listed below scope/select behaviour exactly as in the original.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use crate::http::client;
use crate::metrics;
use crate::models::{CveEntry, Exploitation, Platform};
use crate::nvd::{now_millis, to_millis};
use crate::severity::Severity;

const MAX_LISTED: usize = 15;
const NEW_WINDOW_MS: i64 = 7 * 24 * 60 * 60 * 1000;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Event {
    ZeroDay,
    Kev,
    Severity,
    New,
}

impl Event {
    const ALL: [Event; 4] = [Event::ZeroDay, Event::Kev, Event::Severity, Event::New];

    fn header(self, n: usize, plural: &str) -> String {
        match self {
            Event::ZeroDay => format!(
                ":rotating_light: {n} new actively exploited, unpatched CVE{plural} (CISA KEV, no known patch)"
            ),
            Event::Kev => format!(":warning: {n} CVE{plural} newly added to CISA KEV"),
            Event::Severity => format!(":arrow_up: {n} CVE{plural} raised in severity"),
            Event::New => format!(":new: {n} new CVE{plural} matching your alert rules"),
        }
    }
}

struct Config {
    webhook_url: Option<String>,
    events: HashSet<Event>,
    platforms: Vec<String>,
    vendors: Vec<String>,
    min_severity_rank: u8,
    min_epss: f64,
    dashboard_url: Option<String>,
}

fn csv(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or("")
        .split(',')
        .map(|p| p.trim().to_lowercase())
        .filter(|p| !p.is_empty())
        .collect()
}

fn severity_rank(s: Option<Severity>) -> u8 {
    match s {
        Some(Severity::Low) => 1,
        Some(Severity::Medium) => 2,
        Some(Severity::High) => 3,
        Some(Severity::Critical) => 4,
        None => 0,
    }
}

fn severity_str(s: Option<Severity>) -> &'static str {
    match s {
        Some(Severity::Critical) => "CRITICAL",
        Some(Severity::High) => "HIGH",
        Some(Severity::Medium) => "MEDIUM",
        Some(Severity::Low) => "LOW",
        None => "UNSCORED",
    }
}

fn severity_rank_by_name(s: &str) -> u8 {
    match s {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

fn platform_lower(p: Platform) -> &'static str {
    match p {
        Platform::Windows => "windows",
        Platform::MacOS => "macos",
        Platform::Linux => "linux",
        Platform::IOS => "ios",
        Platform::Android => "android",
        Platform::Network => "network",
        Platform::Server => "server",
        Platform::Cloud => "cloud",
        Platform::Browser => "browser",
        Platform::Firmware => "firmware",
        Platform::Other => "other",
    }
}

fn config() -> Config {
    let get = |k: &str| std::env::var(k).ok();
    let webhook_url = get("ALERT_WEBHOOK_URL")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut events: HashSet<Event> = csv(get("ALERT_EVENTS").as_deref())
        .iter()
        .filter_map(|e| match e.as_str() {
            "zero-day" => Some(Event::ZeroDay),
            "kev" => Some(Event::Kev),
            "severity" => Some(Event::Severity),
            "new" => Some(Event::New),
            _ => None,
        })
        .collect();
    if events.is_empty() {
        events.insert(Event::ZeroDay);
    }

    let min_severity_rank = get("ALERT_MIN_SEVERITY")
        .map(|s| severity_rank_by_name(&s.trim().to_uppercase()))
        .unwrap_or(0);
    let min_epss = get("ALERT_MIN_EPSS")
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|x| (0.0..=1.0).contains(x))
        .unwrap_or(0.0);
    let dashboard_url = get("ALERT_DASHBOARD_URL")
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty());

    Config {
        webhook_url,
        events,
        platforms: csv(get("ALERT_PLATFORMS").as_deref()),
        vendors: csv(get("ALERT_VENDORS").as_deref()),
        min_severity_rank,
        min_epss,
        dashboard_url,
    }
}

// ─── Shared state (module-level, like the TS `alerted`/`lastSeverity`) ─────────

static ALERTED: OnceLock<Mutex<Option<HashSet<String>>>> = OnceLock::new();
static LAST_SEVERITY: OnceLock<Mutex<HashMap<String, Severity>>> = OnceLock::new();

fn alerted() -> &'static Mutex<Option<HashSet<String>>> {
    ALERTED.get_or_init(|| Mutex::new(None))
}

fn last_severity() -> &'static Mutex<HashMap<String, Severity>> {
    LAST_SEVERITY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn is_zero_day(c: &CveEntry) -> bool {
    c.is_known_exploited && !c.has_known_patch
}

fn is_recent(c: &CveEntry) -> bool {
    now_millis() - to_millis(&c.published_date) <= NEW_WINDOW_MS
}

fn in_scope(c: &CveEntry, cfg: &Config) -> bool {
    if !cfg.platforms.is_empty()
        && !c
            .platforms
            .iter()
            .any(|p| cfg.platforms.contains(&platform_lower(*p).to_string()))
    {
        return false;
    }
    if cfg.vendors.is_empty() {
        return true;
    }
    let mut names: Vec<String> = Vec::new();
    if let Some(v) = &c.vendor {
        names.push(v.to_lowercase());
    }
    names.extend(c.affected_products.iter().map(|p| p.to_lowercase()));
    cfg.vendors
        .iter()
        .any(|v| names.iter().any(|n| n.contains(v)))
}

fn meets_thresholds(c: &CveEntry, cfg: &Config) -> bool {
    severity_rank(c.severity) >= cfg.min_severity_rank
        && (cfg.min_epss == 0.0 || c.epss_score.unwrap_or(0.0) >= cfg.min_epss)
}

fn severity_raised(c: &CveEntry) -> bool {
    match last_severity().lock().unwrap().get(&c.cve_id).copied() {
        Some(prev) => severity_rank(c.severity) > severity_rank(Some(prev)),
        // An unknown previous severity isn't a raise: that's a CVE getting its first score.
        None => false,
    }
}

fn event_key(event: Event, c: &CveEntry, cfg: &Config) -> Option<String> {
    match event {
        Event::ZeroDay => is_zero_day(c).then(|| format!("zero-day:{}", c.cve_id)),
        Event::Kev => c.is_known_exploited.then(|| format!("kev:{}", c.cve_id)),
        Event::Severity => (severity_raised(c) && meets_thresholds(c, cfg))
            .then(|| format!("severity:{}:{}", c.cve_id, severity_str(c.severity))),
        Event::New => {
            (is_recent(c) && meets_thresholds(c, cfg)).then(|| format!("new:{}", c.cve_id))
        }
    }
}

fn remember_severity(c: &CveEntry) {
    if let Some(s) = c.severity {
        last_severity().lock().unwrap().insert(c.cve_id.clone(), s);
    }
}

/// Seeds the "already alerted" state from previously persisted data without sending anything.
pub fn seed_alert_baseline(entries: &[CveEntry]) {
    let cfg = config();
    let mut new_set = HashSet::new();
    let mut last = last_severity().lock().unwrap();
    for c in entries {
        if is_zero_day(c) {
            new_set.insert(format!("zero-day:{}", c.cve_id));
        }
        if c.is_known_exploited {
            new_set.insert(format!("kev:{}", c.cve_id));
        }
        // Snapshots have no EPSS, so this can't check ALERT_MIN_EPSS; CVEs below the severity
        // threshold stay unmarked, so one that's later scored higher still alerts.
        if severity_rank(c.severity) >= cfg.min_severity_rank {
            new_set.insert(format!("new:{}", c.cve_id));
        }
        if let Some(s) = c.severity {
            last.insert(c.cve_id.clone(), s);
        }
    }
    *alerted().lock().unwrap() = Some(new_set);
}

// Slack mrkdwn treats <...> as links/mentions and & as an entity.
fn escape_mrkdwn(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() > n {
        let mut t: String = s.chars().take(n - 1).collect();
        t.push('…');
        t
    } else {
        s.to_string()
    }
}

pub fn format_alert(cves: &[CveEntry], dashboard_url: Option<&str>, event: Event) -> String {
    let header = event.header(cves.len(), if cves.len() == 1 { "" } else { "s" });
    let mut lines: Vec<String> = cves
        .iter()
        .take(MAX_LISTED)
        .map(|c| {
            let link = match dashboard_url {
                Some(d) => format!("{d}/cve/{}", c.cve_id),
                None => format!("https://nvd.nist.gov/vuln/detail/{}", c.cve_id),
            };
            let mut facts: Vec<String> = Vec::new();
            facts.push(severity_str(c.severity).to_string());
            if let Some(s) = c.cvss_score {
                facts.push(format!("CVSS {s}"));
            }
            if let Some(s) = c.epss_score {
                facts.push(format!("EPSS {:.1}%", s * 100.0));
            }
            if c.ssvc_exploitation == Some(Exploitation::Active) {
                facts.push("SSVC: active exploitation".to_string());
            }
            if let Some(v) = &c.vendor {
                facts.push(escape_mrkdwn(v));
            }
            format!(
                "• <{link}|{}> — {}\n    {}",
                c.cve_id,
                facts.join(" · "),
                escape_mrkdwn(&truncate(&c.description, 180))
            )
        })
        .collect();
    if cves.len() > MAX_LISTED {
        lines.push(format!("…and {} more", cves.len() - MAX_LISTED));
    }
    let mut out = vec![header];
    out.extend(lines);
    out.join("\n")
}

/// Called after every weekly refresh. Sends one webhook message covering everything not
/// alerted before, each CVE listed once under its most urgent event. Never fails.
pub async fn notify_alerts(entries: &[CveEntry]) {
    let cfg = config();
    let Some(webhook_url) = cfg.webhook_url.clone() else {
        return;
    };

    if alerted().lock().unwrap().is_none() {
        seed_alert_baseline(entries);
        return;
    }

    let mut groups: HashMap<Event, Vec<CveEntry>> = HashMap::new();
    let mut pending_keys: Vec<String> = Vec::new();
    let mut pending_ids: HashSet<String> = HashSet::new();

    {
        let alerted = alerted().lock().unwrap();
        let alerted_set = alerted.as_ref().unwrap();
        for c in entries {
            if !in_scope(c, &cfg) {
                continue;
            }
            for event in Event::ALL {
                if !cfg.events.contains(&event) {
                    continue;
                }
                let Some(key) = event_key(event, c, &cfg) else {
                    continue;
                };
                if alerted_set.contains(&key) {
                    continue;
                }
                pending_keys.push(key);
                if !pending_ids.contains(&c.cve_id) {
                    groups.entry(event).or_default().push(c.clone());
                }
                pending_ids.insert(c.cve_id.clone());
            }
        }
    }

    let mut sent = pending_keys.is_empty();
    if !sent {
        let text = Event::ALL
            .iter()
            .filter(|e| groups.contains_key(e))
            .map(|e| format_alert(&groups[e], cfg.dashboard_url.as_deref(), *e))
            .collect::<Vec<_>>()
            .join("\n\n");

        let body = serde_json::json!({ "text": text, "content": text });
        let result = tokio::time::timeout(
            Duration::from_millis(10000),
            client()
                .post(&webhook_url)
                .header("content-type", "application/json")
                .json(&body)
                .send(),
        )
        .await;

        match result {
            Ok(Ok(res)) if res.status().is_success() => {
                let mut alerted = alerted().lock().unwrap();
                let set = alerted.as_mut().unwrap();
                for key in &pending_keys {
                    set.insert(key.clone());
                }
                sent = true;
                metrics::record_fetch_success("alerts");
            }
            Ok(Ok(res)) => {
                // Webhook URL deliberately not logged — it's a credential.
                metrics::record_fetch_error(
                    "alerts",
                    &format!("Alert webhook failed: {}", res.status()),
                );
            }
            Ok(Err(e)) => {
                metrics::record_fetch_error("alerts", &e.to_string());
            }
            Err(_) => {
                metrics::record_fetch_error("alerts", "timeout");
            }
        }
    }

    // Unsent CVEs keep their old severity, so a severity raise is still detected on the retry.
    for c in entries {
        if sent || !pending_ids.contains(&c.cve_id) {
            remember_severity(c);
        }
    }
}

/// Test hook: forget all alert state.
pub fn reset_alert_state() {
    *alerted().lock().unwrap() = None;
    last_severity().lock().unwrap().clear();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::DeviceType;
    use axum::extract::State;
    use axum::response::IntoResponse;
    use axum::routing::post;
    use axum::{Json, Router};
    use serial_test::serial;
    use std::sync::atomic::{AtomicU16, Ordering};
    use std::sync::Arc;

    fn cve(id: &str) -> CveEntry {
        CveEntry {
            cve_id: id.to_string(),
            description: format!("Description of {id}"),
            published_date: "2026-10-20T00:00:00.000".to_string(),
            last_modified_date: "2026-10-20T00:00:00.000".to_string(),
            severity: Some(Severity::Critical),
            cvss_score: Some(9.8),
            cvss_vector: None,
            epss_score: None,
            epss_percentile: None,
            ssvc_exploitation: None,
            ssvc_automatable: None,
            ssvc_technical_impact: None,
            has_known_patch: false,
            is_known_exploited: true,
            affected_products: vec![],
            patch_urls: vec![],
            references: vec![],
            vendor: Some("examplecorp".to_string()),
            cwe_ids: vec![],
            platforms: vec![Platform::Windows],
            device_type: DeviceType::Endpoint,
        }
    }

    #[derive(Clone, Default)]
    struct Webhook {
        sent: Arc<Mutex<Vec<(String, serde_json::Value)>>>,
        status: Arc<AtomicU16>,
    }

    async fn webhook_handler(
        State(w): State<Webhook>,
        Json(body): Json<serde_json::Value>,
    ) -> axum::response::Response {
        w.sent.lock().unwrap().push(("".to_string(), body));
        (
            axum::http::StatusCode::from_u16(w.status.load(Ordering::SeqCst)).unwrap(),
            "ok",
        )
            .into_response()
    }

    async fn start_webhook(status: u16) -> (String, Webhook) {
        let w = Webhook {
            sent: Arc::new(Mutex::new(Vec::new())),
            status: Arc::new(AtomicU16::new(status)),
        };
        let app = Router::new()
            .route("/hook", post(webhook_handler))
            .with_state(w.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}/hook"), w)
    }

    fn clear_alert_env() {
        for k in [
            "ALERT_WEBHOOK_URL",
            "ALERT_PLATFORMS",
            "ALERT_VENDORS",
            "ALERT_EVENTS",
            "ALERT_MIN_SEVERITY",
            "ALERT_MIN_EPSS",
            "ALERT_DASHBOARD_URL",
        ] {
            std::env::remove_var(k);
        }
    }

    fn recent() -> String {
        let ms = now_millis() - 3_600_000;
        chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
            .unwrap()
            .to_rfc3339()
    }

    #[tokio::test]
    #[serial]
    async fn no_webhook_does_nothing() {
        reset_alert_state();
        clear_alert_env();
        let (_url, w) = start_webhook(200).await;
        std::env::set_var("ALERT_WEBHOOK_URL", "");
        notify_alerts(&[cve("CVE-2026-1000")]).await;
        assert_eq!(w.sent.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    #[serial]
    async fn first_refresh_seeds_then_alerts_new_zero_days_once() {
        reset_alert_state();
        clear_alert_env();
        let (url, w) = start_webhook(200).await;
        std::env::set_var("ALERT_WEBHOOK_URL", &url);

        notify_alerts(&[cve("CVE-2026-1000")]).await;
        assert_eq!(w.sent.lock().unwrap().len(), 0);

        notify_alerts(&[cve("CVE-2026-1000"), cve("CVE-2026-1001")]).await;
        {
            let sent = w.sent.lock().unwrap();
            assert_eq!(sent.len(), 1);
            let text = sent[0].1["text"].as_str().unwrap().to_string();
            assert!(text.contains("CVE-2026-1001"));
            assert!(!text.contains("CVE-2026-1000"));
            assert_eq!(sent[0].1["content"].as_str().unwrap(), text);
        }
        notify_alerts(&[cve("CVE-2026-1000"), cve("CVE-2026-1001")]).await;
        assert_eq!(w.sent.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    #[serial]
    async fn patched_or_non_exploited_are_not_zero_days() {
        reset_alert_state();
        clear_alert_env();
        let (url, w) = start_webhook(200).await;
        std::env::set_var("ALERT_WEBHOOK_URL", &url);

        seed_alert_baseline(&[]);
        let mut patched = cve("CVE-2026-2000");
        patched.has_known_patch = true;
        let mut non_exploited = cve("CVE-2026-2001");
        non_exploited.is_known_exploited = false;
        notify_alerts(&[patched, non_exploited]).await;
        assert_eq!(w.sent.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    #[serial]
    async fn snapshot_baseline_still_alerts_downtime_zero_days() {
        reset_alert_state();
        clear_alert_env();
        let (url, w) = start_webhook(200).await;
        std::env::set_var("ALERT_WEBHOOK_URL", &url);

        seed_alert_baseline(&[cve("CVE-2026-3000")]);
        notify_alerts(&[cve("CVE-2026-3000"), cve("CVE-2026-3001")]).await;
        assert_eq!(w.sent.lock().unwrap().len(), 1);
        let text = w.sent.lock().unwrap()[0].1["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(text.contains("CVE-2026-3001"));
        assert!(!text.contains("CVE-2026-3000"));
    }

    #[tokio::test]
    #[serial]
    async fn platforms_filter_case_insensitive() {
        reset_alert_state();
        clear_alert_env();
        let (url, w) = start_webhook(200).await;
        std::env::set_var("ALERT_WEBHOOK_URL", &url);
        std::env::set_var("ALERT_PLATFORMS", "macos, linux");

        seed_alert_baseline(&[]);
        let mut mac = cve("CVE-2026-4001");
        mac.platforms = vec![Platform::MacOS];
        notify_alerts(&[cve("CVE-2026-4000"), mac]).await;
        let text = w.sent.lock().unwrap()[0].1["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(text.contains("CVE-2026-4001"));
        assert!(!text.contains("CVE-2026-4000"));
    }

    #[tokio::test]
    #[serial]
    async fn failed_webhook_is_retried() {
        reset_alert_state();
        clear_alert_env();
        let (url, w) = start_webhook(500).await;
        std::env::set_var("ALERT_WEBHOOK_URL", &url);

        seed_alert_baseline(&[]);
        notify_alerts(&[cve("CVE-2026-5000")]).await;
        assert_eq!(w.sent.lock().unwrap().len(), 1);

        w.status.store(200, Ordering::SeqCst);
        notify_alerts(&[cve("CVE-2026-5000")]).await;
        assert_eq!(w.sent.lock().unwrap().len(), 2);

        notify_alerts(&[cve("CVE-2026-5000")]).await;
        assert_eq!(w.sent.lock().unwrap().len(), 2);
    }

    #[test]
    #[serial]
    fn upstream_text_cannot_inject_slack_markup() {
        let mut evil = cve("CVE-2026-6000");
        evil.description = "evil <!channel> <https://x.test|click> & more".to_string();
        evil.vendor = Some("<@U123>".to_string());
        let text = format_alert(&[evil], None, Event::ZeroDay);
        assert!(!text.contains("<!channel>"));
        assert!(!text.contains("<@U123>"));
        assert!(!text.contains("<https://x.test"));
        assert!(text.contains("&lt;!channel&gt;"));
        assert!(text.contains("&amp; more"));
    }

    #[test]
    #[serial]
    fn links_go_to_dashboard_or_nvd() {
        let c = cve("CVE-2026-7000");
        assert!(format_alert(std::slice::from_ref(&c), None, Event::ZeroDay)
            .contains("<https://nvd.nist.gov/vuln/detail/CVE-2026-7000|CVE-2026-7000>"));
        assert!(format_alert(
            std::slice::from_ref(&c),
            Some("https://patch.example.test"),
            Event::ZeroDay
        )
        .contains("<https://patch.example.test/cve/CVE-2026-7000|CVE-2026-7000>"));
    }

    #[test]
    #[serial]
    fn long_batches_capped_with_remainder() {
        let many: Vec<CveEntry> = (0..20).map(|i| cve(&format!("CVE-2026-8{i:03}"))).collect();
        let text = format_alert(&many, None, Event::ZeroDay);
        assert!(text.starts_with(":rotating_light: 20 new"));
        assert!(text.ends_with("…and 5 more"));
    }

    #[tokio::test]
    #[serial]
    async fn default_config_only_sends_zero_days() {
        reset_alert_state();
        clear_alert_env();
        let (url, w) = start_webhook(200).await;
        std::env::set_var("ALERT_WEBHOOK_URL", &url);

        seed_alert_baseline(&[]);
        let mut patched = cve("CVE-2026-9000");
        patched.has_known_patch = true;
        let mut benign = cve("CVE-2026-9001");
        benign.is_known_exploited = false;
        benign.has_known_patch = true;
        benign.published_date = recent();
        notify_alerts(&[patched, benign]).await;
        assert_eq!(w.sent.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    #[serial]
    async fn vendors_filter_matches_vendor_or_product() {
        reset_alert_state();
        clear_alert_env();
        let (url, w) = start_webhook(200).await;
        std::env::set_var("ALERT_WEBHOOK_URL", &url);
        std::env::set_var("ALERT_VENDORS", "Fortinet, chrome");

        seed_alert_baseline(&[]);
        let mut fortinet = cve("CVE-2026-9100");
        fortinet.vendor = Some("fortinet".to_string());
        let mut chrome = cve("CVE-2026-9101");
        chrome.vendor = Some("google".to_string());
        chrome.affected_products = vec!["google/chrome".to_string()];
        let mut acme = cve("CVE-2026-9102");
        acme.vendor = Some("acme".to_string());
        let mut null_vendor = cve("CVE-2026-9103");
        null_vendor.vendor = None;

        notify_alerts(&[fortinet, chrome, acme, null_vendor]).await;
        let text = w.sent.lock().unwrap()[0].1["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(text.contains("CVE-2026-9100"));
        assert!(text.contains("CVE-2026-9101"));
        assert!(!text.contains("CVE-2026-9102"));
        assert!(!text.contains("CVE-2026-9103"));
    }

    #[tokio::test]
    #[serial]
    async fn kev_fires_for_patched_and_zero_day_listed_once() {
        reset_alert_state();
        clear_alert_env();
        let (url, w) = start_webhook(200).await;
        std::env::set_var("ALERT_WEBHOOK_URL", &url);
        std::env::set_var("ALERT_EVENTS", "zero-day,kev");

        seed_alert_baseline(&[]);
        let mut patched = cve("CVE-2026-9200");
        patched.has_known_patch = true;
        notify_alerts(&[patched, cve("CVE-2026-9201")]).await;
        let text = w.sent.lock().unwrap()[0].1["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(text.contains("1 new actively exploited"));
        assert!(text.contains("CVE-2026-9201"));
        assert!(text.contains("1 CVE newly added to CISA KEV"));
        assert!(text.contains("CVE-2026-9200"));
        // 9201 is a zero-day; it's listed once under its most urgent event (not also under kev).
        let bullet_lines = text
            .lines()
            .filter(|l| l.starts_with("• ") && l.contains("CVE-2026-9201"))
            .count();
        assert_eq!(bullet_lines, 1);
    }

    #[tokio::test]
    #[serial]
    async fn cve_that_gains_patch_does_not_realert() {
        reset_alert_state();
        clear_alert_env();
        let (url, w) = start_webhook(200).await;
        std::env::set_var("ALERT_WEBHOOK_URL", &url);
        std::env::set_var("ALERT_EVENTS", "zero-day,kev");

        seed_alert_baseline(&[]);
        notify_alerts(&[cve("CVE-2026-9250")]).await;
        let mut patched = cve("CVE-2026-9250");
        patched.has_known_patch = true;
        notify_alerts(&[patched]).await;
        assert_eq!(w.sent.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    #[serial]
    async fn severity_alerts_on_raise_only() {
        reset_alert_state();
        clear_alert_env();
        let (url, w) = start_webhook(200).await;
        std::env::set_var("ALERT_WEBHOOK_URL", &url);
        std::env::set_var("ALERT_EVENTS", "severity");

        let benign = |id: &str, sev: Option<Severity>| {
            let mut c = cve(id);
            c.is_known_exploited = false;
            c.has_known_patch = true;
            c.severity = sev;
            c
        };
        seed_alert_baseline(&[
            benign("CVE-2026-9300", Some(Severity::Medium)),
            benign("CVE-2026-9301", None),
            benign("CVE-2026-9302", Some(Severity::High)),
        ]);

        notify_alerts(&[
            benign("CVE-2026-9300", Some(Severity::High)),
            benign("CVE-2026-9301", Some(Severity::Critical)),
            benign("CVE-2026-9302", Some(Severity::Low)),
        ])
        .await;

        let text = w.sent.lock().unwrap()[0].1["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(text.starts_with(":arrow_up: 1 CVE raised"));
        assert!(text.contains("CVE-2026-9300"));
        assert!(!text.contains("CVE-2026-9301"));
        assert!(!text.contains("CVE-2026-9302"));

        notify_alerts(&[benign("CVE-2026-9300", Some(Severity::Critical))]).await;
        assert_eq!(w.sent.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    #[serial]
    async fn new_applies_thresholds_and_catches_once_scored() {
        reset_alert_state();
        clear_alert_env();
        let (url, w) = start_webhook(200).await;
        std::env::set_var("ALERT_WEBHOOK_URL", &url);
        std::env::set_var("ALERT_EVENTS", "new");
        std::env::set_var("ALERT_MIN_SEVERITY", "high");
        std::env::set_var("ALERT_MIN_EPSS", "0.5");

        seed_alert_baseline(&[]);
        let fresh = |id: &str| {
            let mut c = cve(id);
            c.is_known_exploited = false;
            c.has_known_patch = true;
            c.published_date = recent();
            c
        };
        let mut a = fresh("CVE-2026-9400");
        a.epss_score = Some(0.9);
        let mut b = fresh("CVE-2026-9401");
        b.epss_score = Some(0.1);
        let mut c = fresh("CVE-2026-9402");
        c.severity = Some(Severity::Low);
        c.epss_score = Some(0.9);
        let mut old = cve("CVE-2026-9403");
        old.is_known_exploited = false;
        old.has_known_patch = true;
        old.epss_score = Some(0.9);
        let mut unscored = fresh("CVE-2026-9404");
        unscored.severity = None;
        unscored.epss_score = Some(0.9);

        notify_alerts(&[a, b, c, old, unscored]).await;
        let text = w.sent.lock().unwrap()[0].1["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(text.contains("CVE-2026-9400"));
        assert!(!text.contains("CVE-2026-9401"));
        assert!(!text.contains("CVE-2026-9402"));
        assert!(!text.contains("CVE-2026-9403"));
        assert!(!text.contains("CVE-2026-9404"));

        let mut now_scored = fresh("CVE-2026-9404");
        now_scored.severity = Some(Severity::High);
        now_scored.epss_score = Some(0.9);
        notify_alerts(&[now_scored]).await;
        assert_eq!(w.sent.lock().unwrap().len(), 2);
        assert!(w.sent.lock().unwrap()[1].1["text"]
            .as_str()
            .unwrap()
            .contains("CVE-2026-9404"));
    }

    #[tokio::test]
    #[serial]
    async fn thresholds_never_hold_back_unscored_zero_day() {
        reset_alert_state();
        clear_alert_env();
        let (url, w) = start_webhook(200).await;
        std::env::set_var("ALERT_WEBHOOK_URL", &url);
        std::env::set_var("ALERT_MIN_SEVERITY", "CRITICAL");
        std::env::set_var("ALERT_MIN_EPSS", "0.9");

        seed_alert_baseline(&[]);
        let mut unscored = cve("CVE-2026-9500");
        unscored.severity = None;
        unscored.cvss_score = None;
        notify_alerts(&[unscored]).await;
        let text = w.sent.lock().unwrap()[0].1["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(text.contains("UNSCORED"));
    }

    #[tokio::test]
    #[serial]
    async fn restart_does_not_resend_snapshot() {
        reset_alert_state();
        clear_alert_env();
        let (url, w) = start_webhook(200).await;
        std::env::set_var("ALERT_WEBHOOK_URL", &url);
        std::env::set_var("ALERT_EVENTS", "zero-day,kev,new");

        let mut snap = cve("CVE-2026-9600");
        snap.published_date = recent();
        let snapshot = vec![snap];
        seed_alert_baseline(&snapshot);
        notify_alerts(&snapshot).await;
        assert_eq!(w.sent.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    #[serial]
    async fn invalid_config_falls_back_to_safe_defaults() {
        reset_alert_state();
        clear_alert_env();
        let (url, w) = start_webhook(200).await;
        std::env::set_var("ALERT_WEBHOOK_URL", &url);
        std::env::set_var("ALERT_EVENTS", "bogus");
        std::env::set_var("ALERT_MIN_EPSS", "lots");
        std::env::set_var("ALERT_MIN_SEVERITY", "SPICY");

        seed_alert_baseline(&[]);
        notify_alerts(&[cve("CVE-2026-9700")]).await;
        assert_eq!(w.sent.lock().unwrap().len(), 1);
    }
}
