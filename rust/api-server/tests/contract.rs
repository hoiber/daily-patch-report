//! Contract gate: boot the real axum router against a mock NVD / CISA KEV / EPSS /
//! CVE.org / Red Hat upstream that replays the same fixtures as the TS suite
//! (artifacts/api-server/src/test-support/fake-upstreams.ts), and assert the same
//! golden expectations as artifacts/api-server/src/routes/routes.test.ts.
//!
//! If a handler drifts from lib/api-spec/openapi.yaml, deserialization into the
//! typed `CveEntry` / `KevEntry` models fails here rather than in the dashboard.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};

use api_server::models::{CveDetail, CveEntry, KevEntry};

// ─── Fixture data (mirrors fake-upstreams.ts) ─────────────────────────────────

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn hours_ago_iso(h: i64) -> String {
    let ms = now_millis() - h * 3_600_000;
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .unwrap()
        .format("%Y-%m-%dT%H:%M:%S%.3f")
        .to_string()
}

fn nvd_item(
    id: &str,
    score: Option<f64>,
    hours_ago: i64,
    desc: &str,
    patch_url: Option<&str>,
    cpe: Option<&str>,
) -> Value {
    let published = hours_ago_iso(hours_ago);
    let metrics = match score {
        None => json!({}),
        Some(s) => json!({
            "cvssMetricV31": [{"cvssData": {"baseScore": s, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]
        }),
    };
    let references = match patch_url {
        Some(u) => json!([{"url": u, "tags": ["Patch"]}]),
        None => json!([{"url": "https://example.com/writeup"}]),
    };
    let configurations = match cpe {
        Some(c) => json!([{"nodes": [{"cpeMatch": [{"criteria": c}]}]}]),
        None => json!([]),
    };
    json!({
        "cve": {
            "id": id,
            "published": published,
            "lastModified": published,
            "descriptions": [{"lang": "en", "value": desc}],
            "vulnStatus": "Analyzed",
            "metrics": metrics,
            "references": references,
            "configurations": configurations,
        }
    })
}

fn all_fixture_cves() -> Vec<Value> {
    vec![
        nvd_item(
            "CVE-2026-0001",
            Some(9.8),
            2,
            "Remote code execution in Microsoft Windows SMB server",
            Some("https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-0001"),
            Some("cpe:2.3:o:microsoft:windows_11:*:*:*:*:*:*:*:*"),
        ),
        nvd_item(
            "CVE-2026-0002",
            Some(9.1),
            72,
            "Authentication bypass in Example Router firmware",
            None,
            Some("cpe:2.3:h:examplecorp:router_x1:*:*:*:*:*:*:*:*"),
        ),
        nvd_item(
            "CVE-2026-0003",
            Some(7.5),
            5,
            "Heap overflow in Google Chrome V8",
            Some("https://chromereleases.googleblog.com/2026/10/stable-channel-update.html"),
            Some("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"),
        ),
    ]
}

fn fixture_kev() -> Value {
    json!({
        "vulnerabilities": [{
            "cveID": "CVE-2026-0002",
            "vendorProject": "ExampleCorp",
            "product": "Router X1",
            "vulnerabilityName": "ExampleCorp Router X1 Authentication Bypass",
            "dateAdded": "2026-12-10",
            "shortDescription": "Authentication bypass in Example Router firmware",
            "requiredAction": "Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.",
            "dueDate": "2026-12-10",
            "knownRansomwareCampaignUse": "Unknown"
        }]
    })
}

fn fixture_epss() -> Value {
    json!({
        "data": [
            {"cve": "CVE-2026-0001", "epss": "0.91234", "percentile": "0.99512"},
            {"cve": "CVE-2026-0003", "epss": "0.04120", "percentile": "0.81020"}
        ]
    })
}

fn fixture_cve_org(cve_id: &str) -> Option<Value> {
    if cve_id == "CVE-2026-0003" {
        Some(json!({
            "containers": {
                "cna": { "problemTypes": [{"descriptions": [{"cweId": "CWE-787", "lang": "en", "type": "CWE"}]}] },
                "adp": [{
                    "metrics": [{
                        "other": {
                            "type": "ssvc",
                            "content": { "options": [{"Exploitation": "poc"}, {"Automatable": "yes"}, {"Technical Impact": "total"}] }
                        }
                    }]
                }]
            }
        }))
    } else {
        None
    }
}

// ─── Mock upstream server ─────────────────────────────────────────────────────

#[derive(Clone, Default)]
struct MockState {
    nvd_pub_calls: Arc<AtomicUsize>,
    epss_calls: Arc<Mutex<Vec<String>>>,
}

async fn mock_nvd(
    Query(q): Query<HashMap<String, String>>,
    axum::extract::State(s): axum::extract::State<MockState>,
) -> Json<Value> {
    let all = all_fixture_cves();
    if q.contains_key("pubStartDate") {
        s.nvd_pub_calls.fetch_add(1, Ordering::SeqCst);
        return Json(json!({"totalResults": all.len(), "vulnerabilities": all}));
    }
    if q.contains_key("lastModStartDate") || q.contains_key("kevStartDate") {
        return Json(json!({"totalResults": 0, "vulnerabilities": []}));
    }
    if let Some(cve_id) = q.get("cveId") {
        let hit: Vec<Value> = all
            .into_iter()
            .filter(|i| i["cve"]["id"] == cve_id.as_str())
            .collect();
        return Json(json!({"totalResults": hit.len(), "vulnerabilities": hit}));
    }
    if q.contains_key("hasKev") {
        let hit: Vec<Value> = all_fixture_cves()
            .into_iter()
            .filter(|i| i["cve"]["id"] == "CVE-2026-0002")
            .collect();
        return Json(json!({"totalResults": hit.len(), "vulnerabilities": hit}));
    }
    Json(json!({"totalResults": 0, "vulnerabilities": []}))
}

async fn mock_cisa() -> Json<Value> {
    Json(fixture_kev())
}

async fn mock_epss(
    Query(q): Query<HashMap<String, String>>,
    axum::extract::State(s): axum::extract::State<MockState>,
) -> Json<Value> {
    let ids = q.get("cve").cloned().unwrap_or_default();
    s.epss_calls.lock().unwrap().push(ids.clone());
    let id_set: Vec<&str> = ids.split(',').collect();
    let data: Vec<Value> = fixture_epss()["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| id_set.contains(&e["cve"].as_str().unwrap_or("")))
        .cloned()
        .collect();
    Json(json!({ "data": data }))
}

async fn mock_cve_org(Path(cve_id): Path<String>) -> axum::response::Response {
    match fixture_cve_org(&cve_id) {
        Some(v) => Json(v).into_response(),
        None => (StatusCode::NOT_FOUND, Json(json!({"message": "not found"}))).into_response(),
    }
}

async fn mock_redhat() -> Json<Value> {
    Json(json!([]))
}

async fn start_mock() -> (SocketAddr, MockState) {
    let state = MockState::default();
    let app = Router::new()
        .route("/rest/json/cves/2.0", get(mock_nvd))
        .route(
            "/feeds/known_exploited_vulnerabilities.json",
            get(mock_cisa),
        )
        .route("/data/v1/epss", get(mock_epss))
        .route("/api/cve/{id}", get(mock_cve_org))
        .route("/hydra/rest/securitydata/cve.json", get(mock_redhat))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, state)
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

async fn start_app() -> SocketAddr {
    let app = api_server::build_router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

async fn http_get(base: &SocketAddr, path: &str) -> (StatusCode, Value) {
    let url = format!("http://{base}{path}");
    let res = reqwest::get(&url).await.unwrap();
    let status = res.status();
    let body: Value = res.json().await.unwrap_or(Value::Null);
    (status, body)
}

// ─── The gate ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn contract_gate() {
    let (mock_addr, mock_state) = start_mock().await;
    let mock_base = format!("http://{mock_addr}");

    // Point the app's upstream fetchers at the mock (mirrors the TS globalThis.fetch swap).
    std::env::set_var("NVD_API", "test-key");
    std::env::set_var("NVD_BASE_URL", format!("{mock_base}/rest/json/cves/2.0"));
    std::env::set_var(
        "CISA_KEV_URL",
        format!("{mock_base}/feeds/known_exploited_vulnerabilities.json"),
    );
    std::env::set_var("EPSS_BASE_URL", format!("{mock_base}/data/v1/epss"));
    std::env::set_var("CVE_ORG_BASE_URL", format!("{mock_base}/api/cve"));
    std::env::set_var(
        "REDHAT_BASE_URL",
        format!("{mock_base}/hydra/rest/securitydata/cve.json"),
    );

    let app_addr = start_app().await;

    // GET /api/healthz
    let (status, body) = http_get(&app_addr, "/api/healthz").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");

    // GET /api/cves/weekly returns every fixture CVE, matching the schema.
    let (status, body) = http_get(&app_addr, "/api/cves/weekly").await;
    assert_eq!(status, StatusCode::OK);
    let cves: Vec<CveEntry> = serde_json::from_value(body.clone()).unwrap();
    let mut ids: Vec<String> = cves.iter().map(|c| c.cve_id.clone()).collect();
    ids.sort();
    assert_eq!(ids, ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"]);

    // Sorts patched first, then severity.
    let order: Vec<String> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["cveId"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(order, ["CVE-2026-0001", "CVE-2026-0003", "CVE-2026-0002"]);

    // KEV cross-reference onto isKnownExploited.
    let exploited: HashMap<&str, bool> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["cveId"].as_str().unwrap(),
                c["isKnownExploited"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(exploited.get("CVE-2026-0001"), Some(&false));
    assert_eq!(exploited.get("CVE-2026-0002"), Some(&true));
    assert_eq!(exploited.get("CVE-2026-0003"), Some(&false));

    // EPSS scores from FIRST.org (null when unscored).
    let epss: HashMap<&str, (f64, f64)> = body
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| {
            let id = c["cveId"].as_str()?;
            let s = c["epssScore"].as_f64()?;
            let p = c["epssPercentile"].as_f64()?;
            Some((id, (s, p)))
        })
        .collect();
    assert_eq!(epss.get("CVE-2026-0001"), Some(&(0.91234, 0.99512)));
    assert_eq!(epss.get("CVE-2026-0003"), Some(&(0.0412, 0.8102)));
    assert!(!epss.contains_key("CVE-2026-0002"));

    // SSVC + CWE from CVE.org on 0003.
    let cve_0003 = body
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["cveId"] == "CVE-2026-0003")
        .unwrap();
    assert_eq!(cve_0003["ssvcExploitation"], "poc");
    assert_eq!(cve_0003["ssvcAutomatable"], "yes");
    assert_eq!(cve_0003["ssvcTechnicalImpact"], "total");
    assert_eq!(cve_0003["cweIds"], json!(["CWE-787"]));

    // severity filter.
    let (_, body) = http_get(&app_addr, "/api/cves/weekly?severity=HIGH").await;
    let ids: Vec<String> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["cveId"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids, ["CVE-2026-0003"]);

    // patchedOnly filter.
    let (_, body) = http_get(&app_addr, "/api/cves/weekly?patchedOnly=true").await;
    let arr = body.as_array().unwrap();
    assert!(arr.iter().all(|c| c["hasKnownPatch"].as_bool().unwrap()));
    assert_eq!(arr.len(), 2);

    // Daily = last 24h subset.
    let (status, body) = http_get(&app_addr, "/api/cves/daily").await;
    assert_eq!(status, StatusCode::OK);
    let daily: Vec<CveEntry> = serde_json::from_value(body.clone()).unwrap();
    let mut ids: Vec<String> = daily.iter().map(|c| c.cve_id.clone()).collect();
    ids.sort();
    assert_eq!(ids, ["CVE-2026-0001", "CVE-2026-0003"]);

    // Cached: repeat requests don't re-hit NVD.
    let before = mock_state.nvd_pub_calls.load(Ordering::SeqCst);
    let _ = http_get(&app_addr, "/api/cves/weekly").await;
    let _ = http_get(&app_addr, "/api/cves/daily").await;
    let after = mock_state.nvd_pub_calls.load(Ordering::SeqCst);
    assert_eq!(after, before);

    // EPSS fetched in one batched request.
    {
        let epss_calls = mock_state.epss_calls.lock().unwrap();
        assert_eq!(epss_calls.len(), 1);
        assert_eq!(epss_calls[0].matches("CVE-2026-").count(), 3);
    }

    // KEV catalog, enriched with CVSS from NVD's hasKev query.
    let (status, body) = http_get(&app_addr, "/api/cves/kev").await;
    assert_eq!(status, StatusCode::OK);
    let kev: Vec<KevEntry> = serde_json::from_value(body.clone()).unwrap();
    assert_eq!(kev.len(), 1);
    assert_eq!(kev[0].cve_id, "CVE-2026-0002");
    assert_eq!(kev[0].cvss_score, Some(9.1));

    // CVE detail with KEV details.
    let (status, body) = http_get(&app_addr, "/api/cves/CVE-2026-0002").await;
    assert_eq!(status, StatusCode::OK);
    let detail: CveDetail = serde_json::from_value(body).unwrap();
    assert_eq!(detail.entry.cve_id, "CVE-2026-0002");
    assert_eq!(
        detail.kev_details.as_ref().unwrap().vendor_project,
        "ExampleCorp"
    );

    // Unknown CVE → 404.
    let (status, body) = http_get(&app_addr, "/api/cves/CVE-1999-9999").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({"error": "CVE not found"}));

    // Search falls back to the in-memory cache.
    let (status, body) = http_get(&app_addr, "/api/cves/search?q=chrome").await;
    assert_eq!(status, StatusCode::OK);
    let ids: Vec<String> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["cveId"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids, ["CVE-2026-0003"]);

    // Search filters without a text query.
    let search_ids = |qs: &'static str| async move {
        let (status, body) = http_get(&app_addr, &format!("/api/cves/search?{qs}")).await;
        assert_eq!(status, StatusCode::OK, "{qs}");
        let mut ids: Vec<String> = body
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["cveId"].as_str().unwrap().to_string())
            .collect();
        ids.sort();
        ids
    };
    assert_eq!(search_ids("cwe=CWE-787").await, ["CVE-2026-0003"]);
    assert_eq!(search_ids("exploited=true").await, ["CVE-2026-0002"]);
    assert_eq!(search_ids("severity=HIGH").await, ["CVE-2026-0003"]);
    assert_eq!(search_ids("minEpss=0.5").await, ["CVE-2026-0001"]);
    assert_eq!(
        search_ids("q=router&severity=HIGH").await,
        Vec::<String>::new()
    );

    // Search needs a query or filter.
    for qs in ["", "limit=5", "cwe=79", "minEpss=2", "severity=BOGUS"] {
        let (status, _) = http_get(&app_addr, &format!("/api/cves/search?{qs}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{qs}");
    }

    // Trend is empty without Postgres.
    let (status, body) = http_get(&app_addr, "/api/cves/trend?days=30").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!([]));

    // Validation → 400 naming the field, never echoing the value.
    for (path, field) in [
        ("/api/cves/weekly?severity=BOGUS", "severity"),
        ("/api/cves/daily?severity=critical", "severity"),
        ("/api/cves/trend?days=abc", "days"),
        ("/api/cves/trend?days=3.5", "days"),
        ("/api/cves/changes?field=nope", "field"),
        ("/api/cves/kev?limit=lots", "limit"),
    ] {
        let (status, body) = http_get(&app_addr, path).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
        let msg = body["error"].as_str().unwrap();
        assert!(msg.contains(field), "{path}: {msg}");
    }

    // 400 responses never echo the submitted value back.
    let (status, body) = http_get(
        &app_addr,
        "/api/cves/weekly?severity=%3Cscript%3Ealert(1)%3C/script%3E",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!body.to_string().contains("script"));

    // GET /api/cves/summary and /api/cves/digest are real routes, not CVE IDs
    // (they used to fall through to /api/cves/{cveId} and 502).
    let (status, daily) = http_get(&app_addr, "/api/cves/daily").await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = http_get(&app_addr, "/api/cves/summary").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["totalNew"], daily.as_array().unwrap().len());
    for key in [
        "reportDate",
        "critical",
        "high",
        "medium",
        "low",
        "patched",
        "unpatched",
        "knownExploited",
        "newKevEntries",
        "topVendors",
    ] {
        assert!(body.get(key).is_some(), "summary missing {key}");
    }
    let (status, body) = http_get(&app_addr, "/api/cves/digest").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["totalCves"], 3);
    assert_eq!(body["dailyTrend"].as_array().unwrap().len(), 7);
    let group_total: i64 = body["platformGroups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| {
            assert!(g["topCves"].as_array().unwrap().len() <= 5);
            serde_json::from_value::<Vec<CveEntry>>(g["topCves"].clone()).unwrap();
            g["total"].as_i64().unwrap()
        })
        .sum();
    assert!(
        group_total >= 3,
        "every CVE lands in at least one platform group"
    );

    // Apple patch routes reject unknown platforms before any upstream fetch.
    let (status, _) = http_get(&app_addr, "/api/apple/cves/android/14").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
