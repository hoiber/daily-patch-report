use std::collections::HashMap;
use std::time::Duration;

use serde::Deserialize;

use crate::cache::{cache, ttl};
use crate::config::config;
use crate::http::client;
use crate::metrics;

/// Red Hat's Security Data API lists the RHSA advisories that fix a CVE. An RHSA is firm
/// evidence a fix has shipped, so it only ever adds a patch (never marks anything unpatched).
/// Cached per CVE for 24h; failures are non-fatal.
const BATCH_SIZE: usize = 100;
const TTL_MS: u64 = 24 * 60 * 60 * 1000;
const MAX_ADVISORIES: usize = 3;
const CVE_ID: &str = r"^CVE-\d{4}-\d{4,}$";
const RHSA_ID: &str = r"^RHSA-\d{4}:\d+$";

#[derive(Deserialize)]
struct RedhatRow {
    #[serde(rename = "CVE", default)]
    cve: String,
    #[serde(default)]
    advisories: Option<serde_json::Value>,
}

async fn fetch_batch(cve_ids: &[String]) -> Result<(), String> {
    let url = format!("{}?ids={}", config().redhat_base, cve_ids.join(","));
    let res = tokio::time::timeout(Duration::from_millis(20000), client().get(&url).send())
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| e.to_string())?;
    // 404 means "none of the batch" — a valid empty answer.
    if !res.status().is_success() && res.status() != reqwest::StatusCode::NOT_FOUND {
        return Err(format!("Red Hat fetch failed: {}", res.status()));
    }
    let rows: Vec<RedhatRow> = if res.status().is_success() {
        res.json().await.map_err(|e| e.to_string())?
    } else {
        Vec::new()
    };

    let rhsa_re = regex::Regex::new(RHSA_ID).unwrap();
    let expires_at = ttl(TTL_MS);
    let mut found = std::collections::HashSet::new();
    let mut map = cache().redhat.lock().unwrap();
    for row in &rows {
        if row.cve.is_empty() {
            continue;
        }
        let advisories: Vec<String> = row
            .advisories
            .as_ref()
            .and_then(|a| a.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str())
                    .filter(|s| rhsa_re.is_match(s))
                    .map(|s| s.to_string())
                    .take(MAX_ADVISORIES)
                    .collect()
            })
            .unwrap_or_default();
        map.insert(
            row.cve.clone(),
            crate::cache::Cached {
                value: advisories,
                expires_at,
            },
        );
        found.insert(row.cve.clone());
    }
    for id in cve_ids {
        if !found.contains(id) {
            map.insert(
                id.clone(),
                crate::cache::Cached {
                    value: Vec::new(),
                    expires_at,
                },
            );
        }
    }
    Ok(())
}

/// Returns RHSA IDs for the given CVEs, leaving out those with none. Never fails.
pub async fn get_redhat_advisories(cve_ids: &[String]) -> HashMap<String, Vec<String>> {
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
    let missing: Vec<String> = ids
        .iter()
        .filter(|id| {
            cache()
                .redhat
                .lock()
                .unwrap()
                .get(*id)
                .map(|c| c.expires_at < now)
                .unwrap_or(true)
        })
        .cloned()
        .collect();

    for chunk in missing.chunks(BATCH_SIZE) {
        if let Err(e) = fetch_batch(chunk).await {
            metrics::record_fetch_error("redhat", &e);
            tracing::warn!("Red Hat fetch failed; continuing with cached advisories: {e}");
            break;
        }
        metrics::record_fetch_success("redhat");
    }

    let mut out = HashMap::new();
    let map = cache().redhat.lock().unwrap();
    for id in &ids {
        if let Some(advisories) = map.get(id) {
            if !advisories.value.is_empty() {
                out.insert(id.clone(), advisories.value.clone());
            }
        }
    }
    out
}

/// Marks CVEs with an RHSA as patched and puts the errata links first.
pub fn apply_redhat_advisories(
    entries: &mut [crate::models::CveEntry],
    advisories: &HashMap<String, Vec<String>>,
) {
    for e in entries.iter_mut() {
        let Some(rhsa) = advisories.get(&e.cve_id) else {
            continue;
        };
        e.has_known_patch = true;
        let mut urls: Vec<String> = rhsa
            .iter()
            .map(|id| format!("https://access.redhat.com/errata/{id}"))
            .collect();
        urls.extend(e.patch_urls.clone());
        let mut seen = std::collections::HashSet::new();
        e.patch_urls = urls
            .into_iter()
            .filter(|u| seen.insert(u.clone()))
            .take(5)
            .collect();
    }
}
