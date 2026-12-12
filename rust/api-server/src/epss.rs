use std::collections::HashMap;
use std::time::Duration;

use serde::Deserialize;

use crate::cache::{cache, ttl};
use crate::config::config;
use crate::http::client;
use crate::metrics;

/// EPSS (Exploit Prediction Scoring System, FIRST.org): daily probability (0–1) that a
/// CVE will be exploited in the next 30 days, plus its percentile. Cached per CVE for
/// 24h, fetched in batches only from the scheduled refresh and the single-CVE detail
/// route — never fanned out per list request (see threat_model.md). Failures are
/// non-fatal: entries just keep null.
const BATCH_SIZE: usize = 100;
const TTL_MS: u64 = 24 * 60 * 60 * 1000;
const CVE_ID: &str = r"^CVE-\d{4}-\d{4,}$";

#[derive(Debug, Clone, Copy)]
pub struct EpssScore {
    pub epss_score: f64,
    pub epss_percentile: f64,
}

#[derive(Deserialize)]
struct EpssResponse {
    #[serde(default)]
    data: Vec<EpssRow>,
}

#[derive(Deserialize)]
struct EpssRow {
    cve: String,
    epss: String,
    percentile: String,
}

fn cached(cve_id: &str) -> Option<Option<EpssScore>> {
    let mut map = cache().epss.lock().unwrap();
    match map.get(cve_id) {
        Some(hit) if hit.fresh() => Some(hit.value),
        _ => {
            map.remove(cve_id);
            None
        }
    }
}

async fn fetch_batch(cve_ids: &[String]) -> Result<(), String> {
    let url = format!("{}?cve={}", config().epss_base, cve_ids.join(","));
    let res = tokio::time::timeout(Duration::from_millis(15000), client().get(&url).send())
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| e.to_string())?;
    if !res.status().is_success() {
        return Err(format!("EPSS fetch failed: {}", res.status()));
    }
    let json: EpssResponse = res.json().await.map_err(|e| e.to_string())?;

    let expires_at = ttl(TTL_MS);
    let mut found = std::collections::HashSet::new();
    let mut map = cache().epss.lock().unwrap();
    for row in &json.data {
        let score = row.epss.parse::<f64>();
        let percentile = row.percentile.parse::<f64>();
        let (Ok(score), Ok(percentile)) = (score, percentile) else {
            continue;
        };
        map.insert(
            row.cve.clone(),
            crate::cache::Cached {
                value: Some(EpssScore {
                    epss_score: score,
                    epss_percentile: percentile,
                }),
                expires_at,
            },
        );
        found.insert(row.cve.clone());
    }
    // Brand-new CVEs often aren't scored yet; cache the miss so they aren't re-requested all day.
    for id in cve_ids {
        if !found.contains(id) {
            map.insert(
                id.clone(),
                crate::cache::Cached {
                    value: None,
                    expires_at,
                },
            );
        }
    }
    Ok(())
}

/// Returns EPSS scores for the given CVEs, fetching any not cached. Never fails.
pub async fn get_epss_scores(cve_ids: &[String]) -> HashMap<String, EpssScore> {
    let ids: Vec<String> = cve_ids
        .iter()
        .filter(|id| regex::Regex::new(CVE_ID).unwrap().is_match(id))
        .cloned()
        .collect();
    let ids: Vec<String> = {
        let mut seen = std::collections::HashSet::new();
        ids.into_iter()
            .filter(|id| seen.insert(id.clone()))
            .collect()
    };
    let missing: Vec<String> = ids
        .iter()
        .filter(|id| cached(id).is_none())
        .cloned()
        .collect();

    for chunk in missing.chunks(BATCH_SIZE) {
        if let Err(e) = fetch_batch(chunk).await {
            metrics::record_fetch_error("epss", &e);
            tracing::warn!("EPSS fetch failed; continuing without scores: {e}");
            break;
        }
        metrics::record_fetch_success("epss");
    }

    let mut out = HashMap::new();
    for id in &ids {
        if let Some(Some(score)) = cached(id) {
            out.insert(id.clone(), score);
        }
    }
    out
}

/// Copies EPSS scores onto entries (null where unavailable).
pub fn apply_epss(entries: &mut [crate::models::CveEntry], scores: &HashMap<String, EpssScore>) {
    for e in entries.iter_mut() {
        let s = scores.get(&e.cve_id);
        e.epss_score = s.map(|s| s.epss_score);
        e.epss_percentile = s.map(|s| s.epss_percentile);
    }
}
