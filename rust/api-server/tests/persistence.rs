//! Postgres persistence round-trip tests. Requires a local Postgres reachable via
//! `DATABASE_URL` (the CI/dev environment is expected to have one on 127.0.0.1:5433);
//! if it can't connect, the test skips rather than failing.

use api_server::apple_patches::{AppleCve, AppleRelease};
use api_server::cve_store::CveSearchFilters;
use api_server::models::{CveEntry, DeviceType, Platform};
use api_server::severity::Severity;

fn recent_iso(hours_ago: i64) -> String {
    let ms = chrono::Utc::now().timestamp_millis() - hours_ago * 3_600_000;
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .unwrap()
        .to_rfc3339()
}

fn make_cve(
    id: &str,
    severity: Option<Severity>,
    patch: bool,
    exploited: bool,
    vendor: &str,
    cwe: &str,
    hours_ago: i64,
) -> CveEntry {
    CveEntry {
        cve_id: id.to_string(),
        description: format!("A {vendor} product issue"),
        published_date: recent_iso(hours_ago),
        last_modified_date: recent_iso(hours_ago),
        severity,
        cvss_score: Some(9.8),
        cvss_vector: None,
        epss_score: None,
        epss_percentile: None,
        ssvc_exploitation: None,
        ssvc_automatable: None,
        ssvc_technical_impact: None,
        has_known_patch: patch,
        is_known_exploited: exploited,
        affected_products: vec![format!("{vendor}/product")],
        patch_urls: vec![],
        references: vec![],
        vendor: Some(vendor.to_string()),
        cwe_ids: vec![cwe.to_string()],
        platforms: vec![Platform::Windows],
        device_type: DeviceType::Endpoint,
    }
}

async fn truncate_all() {
    let pool = api_server::db::pool().expect("db pool");
    sqlx::query("TRUNCATE cve_snapshots, cve_changes, apple_releases CASCADE")
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn persistence_roundtrip() {
    let _ = tracing_subscriber::fmt().try_init();
    // Use DATABASE_URL from the environment when set (e.g. CI), else the local dev default.
    if std::env::var("DATABASE_URL").is_err() {
        std::env::set_var(
            "DATABASE_URL",
            "postgres://dpr:dpr@127.0.0.1:5433/dpr?sslmode=disable",
        );
    }
    api_server::db::init().await;
    if !api_server::db::is_configured() {
        eprintln!("SKIP: no Postgres reachable");
        return;
    }
    truncate_all().await;

    // ── Snapshot save + load round-trip ─────────────────────────────────────
    let entries = vec![
        make_cve(
            "CVE-2026-0001",
            Some(Severity::Critical),
            true,
            false,
            "microsoft",
            "CWE-79",
            2,
        ),
        make_cve(
            "CVE-2026-0002",
            Some(Severity::High),
            false,
            true,
            "cisco",
            "CWE-89",
            5,
        ),
    ];
    api_server::cve_store::save_cve_snapshots(&entries).await;

    let loaded = api_server::cve_store::load_cve_snapshots().await.unwrap();
    assert_eq!(loaded.len(), 2);
    let by_id: std::collections::HashMap<&str, &CveEntry> =
        loaded.iter().map(|c| (c.cve_id.as_str(), c)).collect();

    let c1 = by_id["CVE-2026-0001"];
    assert_eq!(c1.severity, Some(Severity::Critical));
    assert!(c1.has_known_patch);
    assert!(!c1.is_known_exploited);
    assert_eq!(c1.vendor.as_deref(), Some("microsoft"));
    assert_eq!(c1.cwe_ids, vec!["CWE-79"]);
    assert_eq!(c1.platforms, vec![Platform::Windows]);
    assert_eq!(c1.device_type, DeviceType::Endpoint);
    assert_eq!(c1.affected_products, vec!["microsoft/product"]);

    // ── Tracked-field change detection ─────────────────────────────────────
    let mut updated = make_cve(
        "CVE-2026-0001",
        Some(Severity::Low),
        true,
        false,
        "microsoft",
        "CWE-79",
        2,
    );
    updated.cvss_score = Some(3.5);
    api_server::cve_store::save_cve_snapshots(&[updated]).await;

    let changes = api_server::cve_store::load_recent_cve_changes(10, None, None, 0).await;
    assert!(!changes.is_empty(), "expected a change row");
    assert!(changes
        .iter()
        .any(|c| c.cve_id == "CVE-2026-0001" && c.field == "severity"));
    let sev_change = changes.iter().find(|c| c.field == "severity").unwrap();
    assert_eq!(sev_change.old_value.as_deref(), Some("CRITICAL"));
    assert_eq!(sev_change.new_value.as_deref(), Some("LOW"));

    // ── Search ──────────────────────────────────────────────────────────────
    let q_search = api_server::cve_store::search_cve_snapshots(
        &CveSearchFilters {
            q: Some("cisco".to_string()),
            cwe: None,
            severity: None,
            exploited: None,
        },
        10,
    )
    .await
    .unwrap();
    assert_eq!(q_search.len(), 1);
    assert_eq!(q_search[0].cve_id, "CVE-2026-0002");

    let cwe_search = api_server::cve_store::search_cve_snapshots(
        &CveSearchFilters {
            q: None,
            cwe: Some("CWE-79".to_string()),
            severity: None,
            exploited: None,
        },
        10,
    )
    .await
    .unwrap();
    assert_eq!(cwe_search.len(), 1);
    assert_eq!(cwe_search[0].cve_id, "CVE-2026-0001");

    let exploited_search = api_server::cve_store::search_cve_snapshots(
        &CveSearchFilters {
            q: None,
            cwe: None,
            severity: None,
            exploited: Some(true),
        },
        10,
    )
    .await
    .unwrap();
    assert_eq!(exploited_search.len(), 1);
    assert_eq!(exploited_search[0].cve_id, "CVE-2026-0002");

    // ── Trend buckets ──────────────────────────────────────────────────────
    let buckets = api_server::cve_store::load_trend_buckets(7).await.unwrap();
    assert_eq!(buckets.len(), 7);
    assert_eq!(buckets.iter().map(|b| b.total).sum::<i64>(), 2);

    // ── Apple release persistence ──────────────────────────────────────────
    let release = AppleRelease {
        version: Some("iOS 26.7".to_string()),
        update_name: Some("iOS 26.7 Update".to_string()),
        release_date: "2026-12-10".to_string(),
        cve_count: 2,
        security_info_url: Some("https://support.apple.com/example".to_string()),
        actively_exploited: false,
    };
    let apple_cves = vec![
        AppleCve {
            cve_id: "CVE-2026-1001".to_string(),
            description: Some("Kernel bug".to_string()),
            actively_exploited: false,
            version_note: None,
            nvd_url: "https://nvd.nist.gov/vuln/detail/CVE-2026-1001".to_string(),
        },
        AppleCve {
            cve_id: "CVE-2026-1002".to_string(),
            description: None,
            actively_exploited: true,
            version_note: None,
            nvd_url: "https://nvd.nist.gov/vuln/detail/CVE-2026-1002".to_string(),
        },
    ];
    api_server::apple_store::save_apple_release("ios", &release, &apple_cves).await;

    let latest = api_server::apple_store::load_latest_apple_releases().await;
    let ios = latest
        .get("ios")
        .unwrap()
        .as_ref()
        .expect("ios release persisted");
    assert_eq!(ios.0.version, "iOS 26.7");
    assert_eq!(ios.0.cve_count, 2);
    assert_eq!(ios.1.len(), 2);

    let cves = api_server::apple_store::load_apple_release_cves("ios", "iOS 26.7")
        .await
        .unwrap();
    assert_eq!(cves.len(), 2);
    assert!(cves.iter().any(|c| c.actively_exploited));

    let history = api_server::apple_store::load_apple_release_history("ios", 50).await;
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].version, "iOS 26.7");

    truncate_all().await;
}
