use std::collections::HashMap;
use std::time::Duration;

use serde::Deserialize;

use crate::cache::{cache, ttl};
use crate::config::config;
use crate::http::client;
use crate::metrics;
use crate::severity::parse_severity;

/// CVE.org's official record for a CVE, carrying CISA's Vulnrichment SSVC decision points.
/// Lookups are cached 24h, capped per refresh, and made only from the scheduled refresh and
/// the single-CVE detail route. Failures are non-fatal.
const TTL_MS: u64 = 24 * 60 * 60 * 1000;
const CONCURRENCY: usize = 8;
const MAX_LOOKUPS: usize = 600;
const CVE_ID: &str = r"^CVE-\d{4}-\d{4,}$";
const CWE_ID: &str = r"^CWE-\d+$";

#[derive(Debug, Clone)]
pub struct CveOrgRecord {
    pub cvss_score: Option<f64>,
    pub cvss_vector: Option<String>,
    pub cwe_ids: Vec<String>,
    pub ssvc_exploitation: Option<crate::models::Exploitation>,
    pub ssvc_automatable: Option<crate::models::Automatable>,
    pub ssvc_technical_impact: Option<crate::models::TechnicalImpact>,
}

#[derive(Deserialize, Default)]
struct CveRecordJson {
    containers: Containers,
}

#[derive(Deserialize, Default)]
struct Containers {
    cna: Option<Container>,
    #[serde(default)]
    adp: Vec<Container>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Container {
    #[serde(default)]
    metrics: Vec<Metric>,
    #[serde(default)]
    problem_types: Vec<ProblemType>,
}

#[derive(Deserialize)]
struct Metric {
    #[serde(rename = "cvssV3_1")]
    cvss_v3_1: Option<CvssData>,
    #[serde(rename = "cvssV3_0")]
    cvss_v3_0: Option<CvssData>,
    #[serde(rename = "cvssV4_0")]
    cvss_v4_0: Option<CvssData>,
    other: Option<MetricOther>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CvssData {
    base_score: Option<f64>,
    vector_string: Option<String>,
}

#[derive(Deserialize)]
struct MetricOther {
    #[serde(rename = "type")]
    kind: Option<String>,
    content: Option<OtherContent>,
}

#[derive(Deserialize)]
struct OtherContent {
    #[serde(default)]
    options: Vec<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Deserialize)]
struct ProblemType {
    #[serde(default)]
    descriptions: Vec<ProblemDescription>,
}

#[derive(Deserialize)]
struct ProblemDescription {
    #[serde(rename = "cweId")]
    cwe_id: Option<String>,
}

fn parse_cve_record(json: &CveRecordJson) -> CveOrgRecord {
    let mut containers: Vec<&Container> = Vec::new();
    if let Some(cna) = &json.containers.cna {
        containers.push(cna);
    }
    for adp in &json.containers.adp {
        containers.push(adp);
    }

    // v3 first (matching NVD), v4 only when nothing else is scored.
    let cvss: Option<&CvssData> = {
        let mut found = None;
        for m in containers.iter().flat_map(|c| c.metrics.iter()) {
            if let Some(c) = m.cvss_v3_1.as_ref().or(m.cvss_v3_0.as_ref()) {
                if c.base_score
                    .map(|s| (0.0..=10.0).contains(&s))
                    .unwrap_or(false)
                {
                    found = Some(c);
                    break;
                }
            }
        }
        if found.is_none() {
            for m in containers.iter().flat_map(|c| c.metrics.iter()) {
                if let Some(c) = m.cvss_v4_0.as_ref() {
                    if c.base_score
                        .map(|s| (0.0..=10.0).contains(&s))
                        .unwrap_or(false)
                    {
                        found = Some(c);
                        break;
                    }
                }
            }
        }
        found
    };

    let cwe_ids: Vec<String> = containers
        .iter()
        .flat_map(|c| c.problem_types.iter())
        .flat_map(|p| p.descriptions.iter())
        .filter_map(|d| d.cwe_id.clone())
        .filter(|id| regex::Regex::new(CWE_ID).unwrap().is_match(id))
        .collect();

    let ssvc: Vec<serde_json::Map<String, serde_json::Value>> = containers
        .iter()
        .flat_map(|c| c.metrics.iter())
        .filter(|m| {
            m.other
                .as_ref()
                .and_then(|o| o.kind.as_ref())
                .map(|k| k.eq_ignore_ascii_case("ssvc"))
                .unwrap_or(false)
        })
        .filter_map(|m| m.other.as_ref().and_then(|o| o.content.as_ref()))
        .flat_map(|c| c.options.clone())
        .collect();

    let option =
        |name: &str| -> Option<&serde_json::Value> { ssvc.iter().find_map(|o| o.get(name)) };

    let one_of_str = |raw: Option<&serde_json::Value>| -> Option<String> {
        raw.and_then(|v| v.as_str()).map(|s| s.to_lowercase())
    };

    CveOrgRecord {
        cvss_score: cvss.and_then(|c| c.base_score),
        cvss_vector: cvss.and_then(|c| c.vector_string.clone()),
        cwe_ids: {
            let mut seen = std::collections::HashSet::new();
            cwe_ids
                .into_iter()
                .filter(|id| seen.insert(id.clone()))
                .collect()
        },
        ssvc_exploitation: match one_of_str(option("Exploitation")).as_deref() {
            Some("none") => Some(crate::models::Exploitation::None),
            Some("poc") => Some(crate::models::Exploitation::Poc),
            Some("active") => Some(crate::models::Exploitation::Active),
            _ => None,
        },
        ssvc_automatable: match one_of_str(option("Automatable")).as_deref() {
            Some("yes") => Some(crate::models::Automatable::Yes),
            Some("no") => Some(crate::models::Automatable::No),
            _ => None,
        },
        ssvc_technical_impact: match one_of_str(option("Technical Impact")).as_deref() {
            Some("partial") => Some(crate::models::TechnicalImpact::Partial),
            Some("total") => Some(crate::models::TechnicalImpact::Total),
            _ => None,
        },
    }
}

async fn lookup(cve_id: &str) -> Result<(), String> {
    let url = format!("{}/{cve_id}", config().cve_org_base);
    let res = tokio::time::timeout(Duration::from_millis(15000), client().get(&url).send())
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| e.to_string())?;
    let expires_at = ttl(TTL_MS);
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        cache().cve_org.lock().unwrap().insert(
            cve_id.to_string(),
            crate::cache::Cached {
                value: None,
                expires_at,
            },
        );
        return Ok(());
    }
    if !res.status().is_success() {
        return Err(format!("CVE.org fetch failed: {}", res.status()));
    }
    let json: CveRecordJson = res.json().await.map_err(|e| e.to_string())?;
    cache().cve_org.lock().unwrap().insert(
        cve_id.to_string(),
        crate::cache::Cached {
            value: Some(parse_cve_record(&json)),
            expires_at,
        },
    );
    Ok(())
}

/// Returns CVE.org records for the given CVEs, most important first. Never fails.
pub async fn get_cve_org_records(cve_ids: &[String]) -> HashMap<String, CveOrgRecord> {
    let re_id = regex::Regex::new(CVE_ID).unwrap();
    let ids: Vec<String> = cve_ids
        .iter()
        .filter(|id| re_id.is_match(id))
        .cloned()
        .collect();
    let ids: Vec<String> = {
        let mut seen = std::collections::HashSet::new();
        ids.into_iter()
            .filter(|id| seen.insert(id.clone()))
            .collect()
    };

    let now = std::time::Instant::now();
    let queue: Vec<String> = ids
        .iter()
        .filter(|id| {
            cache()
                .cve_org
                .lock()
                .unwrap()
                .get(*id)
                .map(|c| c.expires_at < now)
                .unwrap_or(true)
        })
        .take(MAX_LOOKUPS)
        .cloned()
        .collect();

    // Bounded-concurrency workers; on the first error, stop hammering upstream.
    let failed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let next = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let queue = std::sync::Arc::new(queue);
    let mut handles = Vec::new();
    for _ in 0..CONCURRENCY {
        let failed = std::sync::Arc::clone(&failed);
        let next = std::sync::Arc::clone(&next);
        let queue = std::sync::Arc::clone(&queue);
        handles.push(tokio::spawn(async move {
            loop {
                if failed.load(std::sync::atomic::Ordering::Relaxed) {
                    return;
                }
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if i >= queue.len() {
                    return;
                }
                if let Err(e) = lookup(&queue[i]).await {
                    failed.store(true, std::sync::atomic::Ordering::Relaxed);
                    metrics::record_fetch_error("cveOrg", &e);
                    tracing::warn!("CVE.org fetch failed; continuing with cached records: {e}");
                    return;
                }
            }
        }));
    }
    for h in handles {
        let _ = h.await;
    }
    if !failed.load(std::sync::atomic::Ordering::Relaxed) && !queue.is_empty() {
        metrics::record_fetch_success("cveOrg");
    }

    let mut out = HashMap::new();
    let map = cache().cve_org.lock().unwrap();
    for id in &ids {
        if let Some(Some(record)) = map.get(id).map(|c| c.value.as_ref()) {
            out.insert(id.clone(), record.clone());
        }
    }
    out
}

/// Copies SSVC onto entries and fills CVSS/CWE only where NVD has none.
pub fn apply_cve_org(
    entries: &mut [crate::models::CveEntry],
    records: &HashMap<String, CveOrgRecord>,
) {
    for e in entries.iter_mut() {
        let Some(r) = records.get(&e.cve_id) else {
            continue;
        };
        e.ssvc_exploitation = r.ssvc_exploitation;
        e.ssvc_automatable = r.ssvc_automatable;
        e.ssvc_technical_impact = r.ssvc_technical_impact;
        if e.cvss_score.is_none() && r.cvss_score.is_some() {
            e.cvss_score = r.cvss_score;
            e.cvss_vector = r.cvss_vector.clone();
            e.severity = parse_severity(r.cvss_score);
        }
        if e.cwe_ids.is_empty() {
            e.cwe_ids = r.cwe_ids.clone();
        }
    }
}
