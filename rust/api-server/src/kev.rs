use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::Duration;

use serde::Deserialize;

use crate::cache::{cache, ttl};
use crate::config::config;
use crate::http::client;
use crate::metrics;
use crate::models::{CvssEnrichment, KevEntry};
use crate::nvd::NvdResponse;
use crate::platform::{detect_device_type_from_vendor, detect_platform_from_vendor};
use crate::severity::parse_severity;

const KEV_CACHE_TTL: u64 = 60 * 60 * 1000;
const KEV_CVSS_CACHE_TTL: u64 = 6 * 60 * 60 * 1000;
const KEV_CVSS_RETRY_TTL: u64 = 5 * 60 * 1000;

/// True when requiredAction says to apply an update/patch (not merely mitigate/disconnect).
fn detect_patchable(required_action: &str) -> bool {
    let a = required_action.to_lowercase();
    regex::Regex::new(r"apply (updates?|patches?|fix(es)?|the update|the patch)")
        .unwrap()
        .is_match(&a)
        || regex::Regex::new(r"update (to |affected |impacted )?system")
            .unwrap()
            .is_match(&a)
        || regex::Regex::new(r"install (the |available |security )?update")
            .unwrap()
            .is_match(&a)
}

#[derive(Deserialize)]
struct CisaKevFeed {
    #[serde(default)]
    vulnerabilities: Vec<CisaKevVuln>,
}

#[derive(Deserialize)]
struct CisaKevVuln {
    #[serde(rename = "cveID")]
    cve_id: String,
    #[serde(rename = "vendorProject")]
    vendor_project: String,
    product: String,
    #[serde(rename = "vulnerabilityName")]
    vulnerability_name: String,
    #[serde(rename = "dateAdded")]
    date_added: String,
    #[serde(rename = "shortDescription")]
    short_description: String,
    #[serde(rename = "requiredAction")]
    required_action: String,
    #[serde(rename = "dueDate")]
    due_date: String,
    #[serde(rename = "knownRansomwareCampaignUse")]
    known_ransomware_campaign_use: String,
    #[serde(default)]
    notes: Option<String>,
}

/// Fetch CVSS scores for all KEV entries using NVD's hasKev param.
async fn fetch_kev_cvss_map() -> HashMap<String, CvssEnrichment> {
    if let Some(c) = cache().kev_cvss.lock().unwrap().as_ref() {
        if c.fresh() {
            return c.value.clone();
        }
    }

    let mut map: HashMap<String, CvssEnrichment> = HashMap::new();
    let mut start_index = 0usize;
    let page_size = 2000usize;
    let mut total = usize::MAX;
    let mut complete = true;

    while start_index < total {
        let url = format!(
            "{}?hasKev&resultsPerPage={page_size}&startIndex={start_index}",
            config().nvd_base
        );
        let mut req = client()
            .get(&url)
            .header("User-Agent", "CVE-Daily-Report/1.0");
        if let Some(key) = &config().nvd_api_key {
            req = req.header("apiKey", key);
        }
        let res = tokio::time::timeout(Duration::from_millis(60000), req.send()).await;
        match res {
            Ok(Ok(res)) if res.status().is_success() => {
                let json: NvdResponse = match res.json().await {
                    Ok(j) => j,
                    Err(_) => {
                        complete = false;
                        break;
                    }
                };
                total = json.total_results as usize;
                for item in &json.vulnerabilities {
                    let metrics = &item.cve.metrics;
                    let score = metrics
                        .cvss_v31
                        .first()
                        .or_else(|| metrics.cvss_v30.first())
                        .or_else(|| metrics.cvss_v2.first())
                        .and_then(|m| m.cvss_data.base_score);
                    map.insert(
                        item.cve.id.clone(),
                        CvssEnrichment {
                            severity: parse_severity(score),
                            cvss_score: score,
                        },
                    );
                }
                start_index += page_size;
                if start_index < total {
                    tokio::time::sleep(Duration::from_millis(700)).await;
                }
            }
            Ok(Ok(res)) => {
                tracing::warn!(status = %res.status(), "NVD KEV CVSS fetch failed, skipping enrichment");
                complete = false;
                break;
            }
            _ => {
                tracing::warn!("NVD KEV CVSS fetch error, using partial data");
                complete = false;
                break;
            }
        }
    }

    let ttl_ms = if complete {
        KEV_CVSS_CACHE_TTL
    } else {
        KEV_CVSS_RETRY_TTL
    };
    cache()
        .kev_cvss
        .lock()
        .unwrap()
        .replace(crate::cache::Cached {
            value: map.clone(),
            expires_at: ttl(ttl_ms),
        });
    map
}

async fn fetch_cisa_kev_feed() -> Result<CisaKevFeed, String> {
    let res = tokio::time::timeout(
        Duration::from_millis(15000),
        client().get(&config().cisa_kev_url).send(),
    )
    .await
    .map_err(|_| "timeout".to_string())?
    .map_err(|e| e.to_string())?;
    if !res.status().is_success() {
        return Err(format!("KEV fetch failed: {}", res.status()));
    }
    res.json().await.map_err(|e| e.to_string())
}

async fn load_kev_catalog() -> Result<HashMap<String, KevEntry>, String> {
    let (json, cvss_map) =
        tokio::join!(fetch_cisa_kev_feed(), async { fetch_kev_cvss_map().await });
    let json = json?;

    let mut map = HashMap::new();
    for v in &json.vulnerabilities {
        let nvd = cvss_map.get(&v.cve_id);
        map.insert(
            v.cve_id.clone(),
            KevEntry {
                cve_id: v.cve_id.clone(),
                vendor_project: v.vendor_project.clone(),
                product: v.product.clone(),
                vulnerability_name: v.vulnerability_name.clone(),
                date_added: v.date_added.clone(),
                short_description: v.short_description.clone(),
                required_action: v.required_action.clone(),
                due_date: v.due_date.clone(),
                known_ransomware_campaign_use: v.known_ransomware_campaign_use.clone(),
                notes: v.notes.clone(),
                severity: nvd.map(|n| n.severity).unwrap_or(None),
                cvss_score: nvd.and_then(|n| n.cvss_score),
                patchable: detect_patchable(&v.required_action),
                platforms: detect_platform_from_vendor(&v.vendor_project, &v.short_description),
                device_type: detect_device_type_from_vendor(
                    &v.vendor_project,
                    &v.product,
                    &v.short_description,
                ),
            },
        );
    }

    cache().kev.lock().unwrap().replace(crate::cache::Cached {
        value: map.clone(),
        expires_at: ttl(KEV_CACHE_TTL),
    });
    metrics::record_fetch_success("kev");
    Ok(map)
}

/// Deduplicate concurrent KEV fetches (mirrors `kevFetchInFlight` in cves.ts).
type KevResult = Result<HashMap<String, KevEntry>, String>;
type KevSender = tokio::sync::broadcast::Sender<KevResult>;

static KEV_IN_FLIGHT: OnceLock<tokio::sync::Mutex<Option<KevSender>>> = OnceLock::new();

/// Returns the KEV catalog (enriched with CVSS where NVD has it). Cached 1h.
pub async fn fetch_kev_catalog() -> Result<HashMap<String, KevEntry>, String> {
    if let Some(c) = cache().kev.lock().unwrap().as_ref() {
        if c.fresh() {
            return Ok(c.value.clone());
        }
    }

    {
        let guard = KEV_IN_FLIGHT
            .get_or_init(|| tokio::sync::Mutex::new(None))
            .lock()
            .await;
        if let Some(tx) = guard.as_ref() {
            let mut rx = tx.subscribe();
            drop(guard);
            return match rx.recv().await {
                Ok(Ok(v)) => Ok(v),
                Ok(Err(e)) => Err(e),
                Err(_) => Err("KEV fetch cancelled".to_string()),
            };
        }
    }

    let (tx, _) = tokio::sync::broadcast::channel(1);
    *KEV_IN_FLIGHT
        .get_or_init(|| tokio::sync::Mutex::new(None))
        .lock()
        .await = Some(tx.clone());

    let result = load_kev_catalog()
        .await
        .inspect_err(|e| metrics::record_fetch_error("kev", e));

    let _ = tx.send(result.clone());
    *KEV_IN_FLIGHT
        .get_or_init(|| tokio::sync::Mutex::new(None))
        .lock()
        .await = None;
    result
}
