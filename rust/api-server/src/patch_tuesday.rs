//! Patch Tuesday aggregation: MSRC CVRF release digests + a hand-rolled RSS/Atom
//! parser for real-world post-patch breakage reports. Ported from
//! artifacts/api-server/src/routes/patch-tuesday.ts.

use std::collections::HashMap;
use std::sync::{LazyLock, OnceLock};
use std::time::Duration;

use axum::extract::Query;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::cache::ttl;
use crate::http::client;
use crate::metrics;
use crate::models::ErrorResponse;
use crate::url_safety::is_safe_http_url;

// ─── Types (mirror openapi.yaml PatchTuesday* schemas) ────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtRelease {
    pub id: String,
    pub title: String,
    pub release_date: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtCve {
    pub cve_id: String,
    pub title: String,
    pub description: Option<String>,
    pub severity: Option<String>,
    pub cvss_score: Option<f64>,
    pub cvss_vector: Option<String>,
    pub is_exploited: bool,
    pub is_publicly_disclosed: bool,
    pub affected_products: Vec<String>,
    pub kb_articles: Vec<String>,
    pub patch_urls: Vec<String>,
    pub impact_type: Option<String>,
    pub attack_vector: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtIssue {
    pub id: String,
    pub title: String,
    pub url: String,
    pub source: String,
    pub source_url: String,
    pub published_date: String,
    pub summary: String,
    pub category: String,
    pub affected_products: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtIssuesResult {
    pub issues: Vec<PtIssue>,
    pub fetched_at: String,
    pub window_start: String,
    pub window_end: String,
    pub release_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtDigest {
    pub release_id: String,
    pub title: String,
    pub release_date: String,
    pub total_cves: usize,
    pub critical: usize,
    pub important: usize,
    pub moderate: usize,
    pub low: usize,
    pub exploited: usize,
    pub publicly_disclosed: usize,
    pub cves: Vec<PtCve>,
}

/// Intermediate parsed RSS/Atom item (not serialized directly).
#[derive(Debug)]
pub struct RssItem {
    pub title: String,
    pub link: String,
    pub pub_date: String,
    pub description: String,
    pub categories: Vec<String>,
}

// Regexes compiled once (clippy: avoid re-compiling in per-item loops).
static PRODUCT_RES_RE: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    PRODUCT_RES
        .iter()
        .map(|p| Regex::new(&format!("(?i){p}")).unwrap())
        .collect()
});
static DIGIT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d+$").unwrap());
static AV_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"AV:([^/]+)").unwrap());

// ─── Cache (private, like the TS per-route Map cache) ─────────────────────────

struct PtCache {
    releases: std::sync::Mutex<Option<crate::cache::Cached<Vec<PtRelease>>>>,
    digests: std::sync::Mutex<HashMap<String, crate::cache::Cached<PtDigest>>>,
    issues: std::sync::Mutex<HashMap<String, crate::cache::Cached<PtIssuesResult>>>,
}

static PT_CACHE: OnceLock<PtCache> = OnceLock::new();

fn pt_cache() -> &'static PtCache {
    PT_CACHE.get_or_init(|| PtCache {
        releases: std::sync::Mutex::new(None),
        digests: std::sync::Mutex::new(HashMap::new()),
        issues: std::sync::Mutex::new(HashMap::new()),
    })
}

fn metrics_key(key: &str) -> &str {
    if key.starts_with("pt_digest_") {
        "pt_digest"
    } else {
        key
    }
}

// ─── MSRC helpers ─────────────────────────────────────────────────────────────

const MSRC_BASE: &str = "https://api.msrc.microsoft.com/cvrf/v2.0";
const RELEASES_TTL: u64 = 6 * 60 * 60 * 1000;
const DIGEST_TTL: u64 = 60 * 60 * 1000;

#[derive(Deserialize)]
struct MsrcUpdates {
    #[serde(default)]
    value: Vec<MsrcUpdate>,
}

#[derive(Deserialize)]
struct MsrcUpdate {
    #[serde(rename = "ID")]
    id: String,
    #[serde(rename = "DocumentTitle", default)]
    document_title: MsrcText,
    #[serde(rename = "InitialReleaseDate")]
    initial_release_date: String,
}

/// MSRC's /updates sends `DocumentTitle` as a plain string, while CVRF documents
/// wrap text as `{ "Value": ... }`. Accept either so a format difference can't
/// fail the whole release list.
#[derive(Deserialize)]
#[serde(untagged)]
enum MsrcText {
    Plain(String),
    Wrapped {
        #[serde(rename = "Value", default)]
        value: String,
    },
    Other(serde::de::IgnoredAny),
}

impl Default for MsrcText {
    fn default() -> Self {
        MsrcText::Plain(String::new())
    }
}

impl MsrcText {
    fn text(&self) -> &str {
        match self {
            MsrcText::Plain(s) => s,
            MsrcText::Wrapped { value } => value,
            MsrcText::Other(_) => "",
        }
    }
}

async fn fetch_releases() -> Result<Vec<PtRelease>, String> {
    if let Some(c) = pt_cache().releases.lock().unwrap().as_ref() {
        if c.fresh() {
            return Ok(c.value.clone());
        }
    }

    let url = format!("{MSRC_BASE}/updates");
    let res = tokio::time::timeout(
        Duration::from_millis(15000),
        client()
            .get(&url)
            .header("Accept", "application/json")
            .header("User-Agent", "CVE-Daily-Report/1.0")
            .send(),
    )
    .await
    .map_err(|_| "timeout".to_string())?
    .map_err(|e| e.to_string())?;
    if !res.status().is_success() {
        return Err(format!("MSRC updates failed: {}", res.status()));
    }
    let json: MsrcUpdates = res.json().await.map_err(|e| e.to_string())?;

    let id_re = Regex::new(r"^\d{4}-[A-Za-z]+$").unwrap();
    let mut releases: Vec<PtRelease> = json
        .value
        .iter()
        .filter(|r| id_re.is_match(&r.id))
        .map(|r| PtRelease {
            id: r.id.clone(),
            title: if r.document_title.text().is_empty() {
                r.id.clone()
            } else {
                r.document_title.text().to_string()
            },
            release_date: r
                .initial_release_date
                .split('T')
                .next()
                .unwrap_or("")
                .to_string(),
        })
        .collect();
    releases.sort_by(|a, b| b.release_date.cmp(&a.release_date));
    releases.truncate(12);

    pt_cache()
        .releases
        .lock()
        .unwrap()
        .replace(crate::cache::Cached {
            value: releases.clone(),
            expires_at: ttl(RELEASES_TTL),
        });
    metrics::record_fetch_success("ptReleases");
    Ok(releases)
}

// ─── CVRF document parsing ────────────────────────────────────────────────────

fn to_array(v: &serde_json::Value) -> Vec<&serde_json::Value> {
    match v {
        serde_json::Value::Array(a) => a.iter().collect(),
        serde_json::Value::Null => Vec::new(),
        other => vec![other],
    }
}

fn str_val(v: Option<&serde_json::Value>) -> String {
    match v {
        None => String::new(),
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(obj) => obj
            .get("Value")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
    }
}

/// A numeric value that MSRC may encode as a JSON string or number (BaseScore).
fn num_val(v: &serde_json::Value) -> Option<f64> {
    v.as_f64()
        .or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok()))
}

fn parse_cvrf(doc: &serde_json::Value, product_map: &HashMap<String, String>) -> Vec<PtCve> {
    let vulns = to_array(doc.get("Vulnerability").unwrap_or(&serde_json::Value::Null));
    let mut results = Vec::new();

    let severity_order: HashMap<&str, usize> = [
        ("Critical", 0),
        ("Important", 1),
        ("Moderate", 2),
        ("Low", 3),
    ]
    .into_iter()
    .collect();

    for vuln in vulns {
        let cve_id = vuln.get("CVE").and_then(|v| v.as_str()).unwrap_or("");
        if cve_id.is_empty() {
            continue;
        }

        let title = str_val(vuln.get("Title"));
        let title = if title.is_empty() {
            cve_id.to_string()
        } else {
            title
        };

        // Description — Notes is a flat array; Type 1 = FAQ/Description.
        let notes = to_array(vuln.get("Notes").unwrap_or(&serde_json::Value::Null));
        let desc_note = notes
            .iter()
            .find(|n| n.get("Type").and_then(|t| t.as_i64()) == Some(1))
            .copied()
            .or_else(|| notes.first().copied());
        let description = desc_note.and_then(|n| {
            n.get("Value")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        });

        // CVSS — CVSSScoreSets is a flat array; pick highest BaseScore.
        let score_sets = to_array(
            vuln.get("CVSSScoreSets")
                .unwrap_or(&serde_json::Value::Null),
        );
        let score_set = score_sets.iter().copied().reduce(|best, ss| {
            let s = ss.get("BaseScore").and_then(num_val).unwrap_or(0.0);
            let b = best.get("BaseScore").and_then(num_val).unwrap_or(0.0);
            if s > b {
                ss
            } else {
                best
            }
        });
        let cvss_score = score_set
            .and_then(|ss| ss.get("BaseScore"))
            .and_then(num_val);
        let cvss_vector = score_set
            .and_then(|ss| ss.get("Vector"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        // Threats — flat array. Type 0=impact, 1=exploit status, 3=severity.
        let threats = to_array(vuln.get("Threats").unwrap_or(&serde_json::Value::Null));
        let mut severity: Option<String> = None;
        let mut impact_type: Option<String> = None;
        let mut is_exploited = false;
        let mut is_publicly_disclosed = false;

        for t in threats {
            let val = str_val(t.get("Description"));
            match t.get("Type").and_then(|x| x.as_i64()) {
                Some(0) => {
                    if impact_type.is_none() {
                        impact_type = if val.is_empty() { None } else { Some(val) };
                    }
                }
                Some(1) => {
                    let lower = val.to_lowercase();
                    if lower.contains("exploited:yes") {
                        is_exploited = true;
                    }
                    if lower.contains("publicly disclosed:yes") {
                        is_publicly_disclosed = true;
                    }
                }
                Some(3) => {
                    let order = severity_order.get(val.as_str()).copied().unwrap_or(99);
                    let cur = severity
                        .as_deref()
                        .and_then(|s| severity_order.get(s).copied())
                        .unwrap_or(99);
                    if order < cur {
                        severity = Some(val);
                    }
                }
                _ => {}
            }
        }

        // Affected products — ProductStatuses, Type 3 = Known Affected.
        let statuses = to_array(
            vuln.get("ProductStatuses")
                .unwrap_or(&serde_json::Value::Null),
        );
        let mut affected_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
        for s in statuses {
            if s.get("Type").and_then(|t| t.as_i64()) == Some(3) {
                for id in to_array(s.get("ProductID").unwrap_or(&serde_json::Value::Null)) {
                    if let Some(id) = id.as_str() {
                        affected_ids.insert(id.to_string());
                    }
                }
            }
        }
        if affected_ids.is_empty() {
            for ss in &score_sets {
                for id in to_array(ss.get("ProductID").unwrap_or(&serde_json::Value::Null)) {
                    if let Some(id) = id.as_str() {
                        affected_ids.insert(id.to_string());
                    }
                }
            }
        }
        let digit_re = &*DIGIT_RE;
        let affected_products: Vec<String> = affected_ids
            .iter()
            .map(|id| product_map.get(id).cloned().unwrap_or_else(|| id.clone()))
            .filter(|name| !digit_re.is_match(name))
            .take(15)
            .collect();

        // KB articles & patch URLs — Remediations, Type 2 or 1.
        let remediations = to_array(vuln.get("Remediations").unwrap_or(&serde_json::Value::Null));
        let mut kb_articles: Vec<String> = Vec::new();
        let mut patch_urls: Vec<String> = Vec::new();
        for rem in remediations {
            let rtype = rem.get("Type").and_then(|t| t.as_i64());
            if rtype == Some(2) || rtype == Some(1) {
                let url = rem.get("URL").and_then(|v| v.as_str()).unwrap_or("");
                if is_safe_http_url(Some(url)) {
                    patch_urls.push(url.to_string());
                    let desc = str_val(rem.get("Description"));
                    if !desc.is_empty() {
                        kb_articles.push(desc);
                    }
                }
            }
        }

        // Derive attackVector from CVSS vector string.
        let mut attack_vector: Option<String> = None;
        if let Some(vec) = &cvss_vector {
            let av_re = &*AV_RE;
            if let Some(m) = av_re.captures(vec) {
                let av = m.get(1).unwrap().as_str();
                attack_vector = Some(
                    match av {
                        "N" => "Network",
                        "A" => "Adjacent",
                        "L" => "Local",
                        "P" => "Physical",
                        other => other,
                    }
                    .to_string(),
                );
            }
        }

        let mut seen_kb = std::collections::HashSet::new();
        let kb_articles: Vec<String> = kb_articles
            .into_iter()
            .filter(|k| seen_kb.insert(k.clone()))
            .take(5)
            .collect();
        let mut seen_patch = std::collections::HashSet::new();
        let patch_urls: Vec<String> = patch_urls
            .into_iter()
            .filter(|p| seen_patch.insert(p.clone()))
            .take(5)
            .collect();

        results.push(PtCve {
            cve_id: cve_id.to_string(),
            title,
            description,
            severity,
            cvss_score: cvss_score.filter(|s| !s.is_nan()),
            cvss_vector,
            is_exploited,
            is_publicly_disclosed,
            affected_products,
            kb_articles,
            patch_urls,
            impact_type,
            attack_vector,
        });
    }

    let sev_order: HashMap<&str, usize> = [
        ("Critical", 0),
        ("Important", 1),
        ("Moderate", 2),
        ("Low", 3),
    ]
    .into_iter()
    .collect();
    results.sort_by(|a, b| {
        if a.is_exploited != b.is_exploited {
            return if a.is_exploited {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Greater
            };
        }
        if a.is_publicly_disclosed != b.is_publicly_disclosed {
            return if a.is_publicly_disclosed {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Greater
            };
        }
        let sa = a
            .severity
            .as_deref()
            .and_then(|s| sev_order.get(s).copied())
            .unwrap_or(4);
        let sb = b
            .severity
            .as_deref()
            .and_then(|s| sev_order.get(s).copied())
            .unwrap_or(4);
        if sa != sb {
            return sa.cmp(&sb);
        }
        (b.cvss_score.unwrap_or(0.0))
            .partial_cmp(&a.cvss_score.unwrap_or(0.0))
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    results
}

async fn fetch_digest(release_id: &str) -> Result<PtDigest, String> {
    let cache_key = format!("pt_digest_{release_id}");
    {
        let digests = pt_cache().digests.lock().unwrap();
        if let Some(c) = digests.get(&cache_key) {
            if c.fresh() {
                metrics::record_cache_hit(metrics_key(&cache_key));
                return Ok(c.value.clone());
            }
        }
        metrics::record_cache_miss(metrics_key(&cache_key));
    }

    let url = format!("{MSRC_BASE}/cvrf/{release_id}");
    let res = tokio::time::timeout(
        Duration::from_millis(30000),
        client()
            .get(&url)
            .header("Accept", "application/json")
            .header("User-Agent", "CVE-Daily-Report/1.0")
            .send(),
    )
    .await
    .map_err(|_| "timeout".to_string())?
    .map_err(|e| e.to_string())?;
    if !res.status().is_success() {
        return Err(format!(
            "MSRC CVRF fetch failed: {} for {release_id}",
            res.status()
        ));
    }
    let doc: serde_json::Value = res.json().await.map_err(|e| e.to_string())?;

    let mut product_map = HashMap::new();
    for p in to_array(
        doc.get("ProductTree")
            .and_then(|t| t.get("FullProductName"))
            .unwrap_or(&serde_json::Value::Null),
    ) {
        if let (Some(id), Some(name)) = (
            p.get("ProductID").and_then(|v| v.as_str()),
            p.get("Value").and_then(|v| v.as_str()),
        ) {
            product_map.insert(id.to_string(), name.to_string());
        }
    }

    let cves = parse_cvrf(&doc, &product_map);
    let title = str_val(doc.get("DocumentTitle"));
    let title = if title.is_empty() {
        release_id.to_string()
    } else {
        title
    };
    let release_date = doc
        .get("DocumentTracking")
        .and_then(|t| {
            t.get("InitialReleaseDate")
                .or_else(|| t.get("CurrentReleaseDate"))
        })
        .and_then(|v| v.as_str())
        .map(|s| s.split('T').next().unwrap_or("").to_string())
        .unwrap_or_default();

    let digest = PtDigest {
        release_id: release_id.to_string(),
        title,
        release_date,
        total_cves: cves.len(),
        critical: cves
            .iter()
            .filter(|c| c.severity.as_deref() == Some("Critical"))
            .count(),
        important: cves
            .iter()
            .filter(|c| c.severity.as_deref() == Some("Important"))
            .count(),
        moderate: cves
            .iter()
            .filter(|c| c.severity.as_deref() == Some("Moderate"))
            .count(),
        low: cves
            .iter()
            .filter(|c| c.severity.as_deref() == Some("Low"))
            .count(),
        exploited: cves.iter().filter(|c| c.is_exploited).count(),
        publicly_disclosed: cves.iter().filter(|c| c.is_publicly_disclosed).count(),
        cves,
    };

    pt_cache().digests.lock().unwrap().insert(
        cache_key,
        crate::cache::Cached {
            value: digest.clone(),
            expires_at: ttl(DIGEST_TTL),
        },
    );
    metrics::record_fetch_success("ptDigest");
    Ok(digest)
}

// ─── RSS / Known Issues ───────────────────────────────────────────────────────

fn extract_tag(block: &str, tag: &str) -> String {
    let cdata = Regex::new(&format!(
        r"(?i)<{tag}[^>]*>\s*<!\[CDATA\[([\s\S]*?)\]\]>\s*</{tag}>"
    ))
    .unwrap();
    let plain = Regex::new(&format!(r"(?i)<{tag}[^>]*>([\s\S]*?)</{tag}>")).unwrap();
    cdata
        .captures(block)
        .or_else(|| plain.captures(block))
        .map(|c| c.get(1).unwrap().as_str().trim().to_string())
        .unwrap_or_default()
}

fn strip_html(html: &str) -> String {
    let tag_re = Regex::new(r"<[^>]+>").unwrap();
    let mut s = tag_re.replace_all(html, " ").to_string();
    s = s
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'");
    let num_re = Regex::new(r"&#\d+;").unwrap();
    s = num_re.replace_all(&s, "").to_string();
    let ws_re = Regex::new(r"\s{2,}").unwrap();
    ws_re.replace_all(&s, " ").trim().to_string()
}

/// Unified RSS 2.0 + Atom 1.0 parser (Reddit returns Atom).
pub fn parse_rss_items(xml: &str) -> Vec<RssItem> {
    let block_re = Regex::new(r"(?i)<(?:item|entry)[^>]*>([\s\S]*?)</(?:item|entry)>").unwrap();
    let href_re = Regex::new(r#"(?i)<link[^>]+href="([^"]+)"[^>]*/?>"#).unwrap();
    let cat_re =
        Regex::new(r#"(?i)<category[^>]*>(?:<!\[CDATA\[)?([\s\S]*?)(?:\]\]>)?</category>"#)
            .unwrap();

    let mut items = Vec::new();
    for cap in block_re.captures_iter(xml) {
        let block = cap.get(1).unwrap().as_str();
        let title = strip_html(&extract_tag(block, "title"));

        let mut link = extract_tag(block, "link");
        if link.is_empty() {
            if let Some(h) = href_re.captures(block) {
                link = h.get(1).unwrap().as_str().to_string();
            }
        }
        if link.is_empty() {
            let guid = extract_tag(block, "guid");
            let id = extract_tag(block, "id");
            link = if !guid.is_empty() { guid } else { id };
        }
        if !is_safe_http_url(Some(&link)) {
            link = String::new();
        }

        let pub_date = [
            extract_tag(block, "pubDate"),
            extract_tag(block, "published"),
            extract_tag(block, "updated"),
            extract_tag(block, "dc:date"),
        ]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or_default();

        let raw_desc = [
            extract_tag(block, "content:encoded"),
            extract_tag(block, "content"),
            extract_tag(block, "description"),
            extract_tag(block, "summary"),
        ]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or_default();
        let description = strip_html(&raw_desc);

        let mut categories = Vec::new();
        for c in cat_re.captures_iter(block) {
            categories.push(c.get(1).unwrap().as_str().trim().to_string());
        }

        if !title.is_empty() && !link.is_empty() {
            items.push(RssItem {
                title,
                link,
                pub_date,
                description,
                categories,
            });
        }
    }
    items
}

fn simple_hash(s: &str) -> String {
    let mut h: i32 = 0;
    for c in s.encode_utf16() {
        h = h.wrapping_mul(31).wrapping_add(c as i32);
    }
    let n = h.unsigned_abs() as u64;
    base36(n)
}

fn base36(mut n: u64) -> String {
    const DIGITS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    if n == 0 {
        return "0".to_string();
    }
    let mut s = Vec::new();
    while n > 0 {
        s.push(DIGITS[(n % 36) as usize] as char);
        n /= 36;
    }
    s.iter().rev().collect()
}

const PRODUCT_RES: &[&str] = &[
    r"Windows 11(?:\s+\d+H\d+)?",
    r"Windows 10(?:\s+\d+H\d+)?",
    r"Windows Server\s+\d{4}(?:\s+R2)?",
    r"Microsoft 365",
    r"Office\s+\d{4}",
    r"Exchange Server(?:\s+\d{4})?",
    r"SharePoint(?:\s+Server)?",
    r"SQL Server(?:\s+\d{4})?",
    r"Microsoft Teams",
    r"Microsoft Edge",
    r"Outlook(?:\s+\d{4})?",
    r"OneDrive",
    r"Azure",
    r"Microsoft Defender",
    r"\.NET\s+(?:Framework\s+)?[\d.]+",
    r"BitLocker",
    r"Hyper-V",
    r"Secure Boot",
    r"TPM",
    r"Remote Desktop",
    r"RDP",
    r"VPN",
    r"print(?:er|ing)",
    r"WSL",
    r"Windows Subsystem",
    r"Task Manager",
];

fn extract_affected_products(text: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for re in PRODUCT_RES_RE.iter() {
        if let Some(m) = re.find(text) {
            let trimmed = m.as_str().trim().to_string();
            if !found.contains(&trimmed) {
                found.push(trimmed);
            }
        }
    }
    found.truncate(8);
    found
}

const CATEGORY_RULES: &[(&str, &str)] = &[
    (
        "Bug",
        r"bsod|blue screen|boot loop|won.t boot|fails? to boot|restart loop|crash(?:ing|es)?|freeze|hang(?:ing)?|0x[0-9a-f]{6,}",
    ),
    (
        "Regression",
        r"regression|broke(?:n| after)?|breaking change|no longer work|stops? work(?:ing)?|fail(?:s|ed)? after|stop(?:ped)? after|issue after|problem after|after (?:the )?(?:update|patch|installing)",
    ),
    (
        "Workaround",
        r"workaround|mitigation|how to fix|how to resolve|temporary fix|rollback|uninstall.*update|remove.*patch",
    ),
    (
        "Advisory",
        r"advisory|warning|caution|do not install|recommend against|hold off|delay.*update|pause.*update",
    ),
    (
        "Analysis",
        r"analysis|summary|recap|review|overview|roundup|what.s new|what to expect",
    ),
];

static CATEGORY_RULES_RE: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    CATEGORY_RULES
        .iter()
        .map(|(cat, pat)| (*cat, Regex::new(&format!("(?i){pat}")).unwrap()))
        .collect()
});

pub fn classify_issue(title: &str, description: &str) -> &'static str {
    let text = format!("{title} {description}");
    for (category, re) in CATEGORY_RULES_RE.iter() {
        if re.is_match(&text) {
            return category;
        }
    }
    "Discussion"
}

// ─── Sources ──────────────────────────────────────────────────────────────────

const PT_ISSUE_RE: &str = r"patch tuesday|cumulative update|kb\d{5,7}|windows update|after (?:the )?(?:update|patch|installing)|bitlocker|bsod|blue screen|boot loop|won.t boot|restart loop|crash(?:ing)?|broke(?:n)? after|regression|known issue|issue after|problem after|update caus|patch caus|update broke|update break|rollback|uninstall.*update";

struct Source {
    name: &'static str,
    url: &'static str,
    site_url: &'static str,
    keywords: &'static str,
}

const SOURCES: &[Source] = &[
    Source {
        name: "r/sysadmin",
        url: "https://www.reddit.com/r/sysadmin/new.rss",
        site_url: "https://www.reddit.com/r/sysadmin",
        keywords: r"patch tuesday|cumulative update|kb\d{5,7}|windows update|bitlocker|bsod|blue screen|boot loop|won.t boot|after (?:the )?(?:update|patch)|update broke|update causing|regression|known issue",
    },
    Source {
        name: "r/Windows10",
        url: "https://www.reddit.com/r/Windows10/new.rss",
        site_url: "https://www.reddit.com/r/Windows10",
        keywords: PT_ISSUE_RE,
    },
    Source {
        name: "r/Windows11",
        url: "https://www.reddit.com/r/Windows11/new.rss",
        site_url: "https://www.reddit.com/r/Windows11",
        keywords: PT_ISSUE_RE,
    },
    Source {
        name: "BleepingComputer",
        url: "https://www.bleepingcomputer.com/feed/",
        site_url: "https://www.bleepingcomputer.com",
        keywords: r"patch tuesday|cumulative update|known issue|windows update|microsoft update|kb\d{5,7}|windows.*(?:bug|regression|issue|crash|bsod)",
    },
    Source {
        name: "Microsoft Tech Community",
        url: "https://techcommunity.microsoft.com/t5/windows-it-pro-blog/bg-p/Windows10Blog/rss/board",
        site_url: "https://techcommunity.microsoft.com/t5/windows-it-pro-blog",
        keywords: r"patch tuesday|cumulative update|known issue|update|security|advisory",
    },
];

async fn fetch_known_issues(
    release_id: &str,
    releases: &[PtRelease],
) -> Result<PtIssuesResult, String> {
    let cache_key = format!("pt_issues_{release_id}");
    {
        let issues = pt_cache().issues.lock().unwrap();
        if let Some(c) = issues.get(&cache_key) {
            if c.fresh() {
                metrics::record_cache_hit(metrics_key(&cache_key));
                return Ok(c.value.clone());
            }
        }
        metrics::record_cache_miss(metrics_key(&cache_key));
    }

    let release = releases
        .iter()
        .find(|r| r.id == release_id)
        .ok_or_else(|| format!("Release {release_id} not found"))?;
    let pt_date = chrono::NaiveDate::parse_from_str(&release.release_date, "%Y-%m-%d").ok();
    let pt_epoch = pt_date
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map(|dt| dt.and_utc().timestamp_millis())
        .unwrap_or(0);
    let window_start_ms = pt_epoch - 24 * 60 * 60 * 1000;
    let window_end_ms = pt_epoch + 35 * 24 * 60 * 60 * 1000;

    let mut all_issues: Vec<PtIssue> = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for source in SOURCES {
        let res = tokio::time::timeout(
            Duration::from_millis(15000),
            client()
                .get(source.url)
                .header(
                    "User-Agent",
                    "CVE-Daily-Report/1.0 (Patch Tuesday Issue Tracker)",
                )
                .header("Accept", "application/rss+xml, application/xml, text/xml")
                .send(),
        )
        .await;
        let res = match res {
            Ok(Ok(r)) => r,
            _ => {
                tracing::warn!(source = source.name, "RSS source fetch failed — skipping");
                continue;
            }
        };
        if !res.status().is_success() {
            tracing::warn!(source = source.name, status = %res.status(), "RSS feed returned non-200");
            continue;
        }
        let xml = match res.text().await {
            Ok(x) => x,
            Err(_) => continue,
        };
        let items = parse_rss_items(&xml);
        let keyword_re = Regex::new(&format!("(?i){}", source.keywords)).unwrap();

        for item in items {
            let pub_ts = parse_pub_date(&item.pub_date);
            let Some(pub_ts) = pub_ts else { continue };
            if pub_ts < window_start_ms || pub_ts > window_end_ms {
                continue;
            }
            let text = format!("{} {}", item.title, item.description);
            if !keyword_re.is_match(&text) {
                continue;
            }
            let id = simple_hash(&item.link);
            if seen.contains(&id) {
                continue;
            }
            seen.insert(id.clone());

            let summary = if item.description.chars().count() > 400 {
                let mut s: String = item.description.chars().take(400).collect();
                s.push('…');
                s
            } else {
                item.description.clone()
            };
            let products = extract_affected_products(&text);
            let published_date = format_date(pub_ts);
            let category = classify_issue(&item.title, &item.description).to_string();

            all_issues.push(PtIssue {
                id,
                title: item.title,
                url: item.link,
                source: source.name.to_string(),
                source_url: source.site_url.to_string(),
                published_date,
                summary,
                category,
                affected_products: products,
            });
        }
    }

    all_issues.sort_by(|a, b| b.published_date.cmp(&a.published_date));

    let now_ms = crate::nvd::now_millis();
    let is_current_month = now_ms >= window_start_ms && now_ms <= window_end_ms;
    let ttl_ms = if is_current_month {
        30 * 60 * 1000
    } else {
        4 * 60 * 60 * 1000
    };

    let result = PtIssuesResult {
        issues: all_issues,
        fetched_at: chrono::Utc::now().to_rfc3339(),
        window_start: format_date(window_start_ms),
        window_end: format_date(window_end_ms),
        release_id: release_id.to_string(),
    };

    pt_cache().issues.lock().unwrap().insert(
        cache_key,
        crate::cache::Cached {
            value: result.clone(),
            expires_at: ttl(ttl_ms),
        },
    );
    Ok(result)
}

fn parse_pub_date(s: &str) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    // RFC2822 (RSS pubDate) or RFC3339 (Atom updated/published).
    if let Ok(dt) = chrono::DateTime::parse_from_rfc2822(s) {
        return Some(dt.timestamp_millis());
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s) {
        return Some(dt.timestamp_millis());
    }
    None
}

fn format_date(ms: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_default()
}

// ─── Routes ───────────────────────────────────────────────────────────────────

type PtResult<T> = Result<Json<T>, (StatusCode, Json<ErrorResponse>)>;

fn pt_upstream(msg: &str) -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::BAD_GATEWAY,
        Json(ErrorResponse {
            error: msg.to_string(),
        }),
    )
}

async fn issues(Query(q): Query<HashMap<String, String>>) -> PtResult<PtIssuesResult> {
    let releases = match fetch_releases().await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "Failed to fetch PT known issues");
            return Err(pt_upstream("Failed to fetch known issues"));
        }
    };
    let release_id = q
        .get("releaseId")
        .cloned()
        .or_else(|| releases.first().map(|r| r.id.clone()));
    let Some(release_id) = release_id else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "No releases available".to_string(),
            }),
        ));
    };
    match fetch_known_issues(&release_id, &releases).await {
        Ok(r) => Ok(Json(r)),
        Err(e) => {
            tracing::error!(error = %e, "Failed to fetch PT known issues");
            Err(pt_upstream("Failed to fetch known issues"))
        }
    }
}

async fn releases() -> PtResult<Vec<PtRelease>> {
    match fetch_releases().await {
        Ok(r) => Ok(Json(r)),
        Err(e) => {
            tracing::error!(error = %e, "Failed to fetch PT releases");
            Err(pt_upstream("Failed to fetch Patch Tuesday releases"))
        }
    }
}

async fn digest(Query(q): Query<HashMap<String, String>>) -> PtResult<PtDigest> {
    let release_id = match q.get("releaseId").cloned() {
        Some(id) => id,
        None => match fetch_releases().await {
            Ok(r) => match r.first().map(|r| r.id.clone()) {
                Some(id) => id,
                None => return Err(pt_upstream("Failed to fetch Patch Tuesday data")),
            },
            Err(e) => {
                tracing::error!(error = %e, "Failed to fetch PT digest");
                return Err(pt_upstream("Failed to fetch Patch Tuesday data"));
            }
        },
    };
    match fetch_digest(&release_id).await {
        Ok(d) => Ok(Json(d)),
        Err(e) => {
            tracing::error!(error = %e, "Failed to fetch PT digest");
            Err(pt_upstream("Failed to fetch Patch Tuesday data"))
        }
    }
}

pub fn router() -> Router {
    Router::new()
        .route("/api/patch-tuesday/issues", get(issues))
        .route("/api/patch-tuesday/releases", get(releases))
        .route("/api/patch-tuesday", get(digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msrc_updates_accept_plain_and_wrapped_titles() {
        // The live /updates feed sends DocumentTitle as a plain string; this used to
        // fail the whole decode and 502 every Patch Tuesday route.
        let json = r#"{"value":[
            {"ID":"2026-Dec","Alias":"2026-Dec","DocumentTitle":"December 2026 Security Updates","Severity":null,"InitialReleaseDate":"2026-12-09T08:00:00Z","CurrentReleaseDate":"2026-12-09T08:00:00Z","CvrfUrl":"x"},
            {"ID":"2026-Nov","DocumentTitle":{"Value":"November 2026 Security Updates"},"InitialReleaseDate":"2026-11-11T08:00:00Z"},
            {"ID":"2026-Oct","DocumentTitle":null,"InitialReleaseDate":"2026-10-14T08:00:00Z"},
            {"ID":"2026-Sep","InitialReleaseDate":"2026-09-09T08:00:00Z"}
        ]}"#;
        let parsed: MsrcUpdates = serde_json::from_str(json).unwrap();
        let titles: Vec<&str> = parsed
            .value
            .iter()
            .map(|u| u.document_title.text())
            .collect();
        assert_eq!(
            titles,
            [
                "December 2026 Security Updates",
                "November 2026 Security Updates",
                "",
                ""
            ]
        );
    }

    #[test]
    fn parses_standard_rss_item() {
        let xml = r#"
    <rss><channel>
      <item>
        <title>Windows 11 update causes BSOD on some devices</title>
        <link>https://example.com/post/1</link>
        <pubDate>Tue, 08 Jul 2026 10:00:00 GMT</pubDate>
        <description><![CDATA[Some users report a blue screen after installing.]]></description>
        <category>Windows</category>
        <category>Bugs</category>
      </item>
    </channel></rss>
    "#;
        let items = parse_rss_items(xml);
        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0].title,
            "Windows 11 update causes BSOD on some devices"
        );
        assert_eq!(items[0].link, "https://example.com/post/1");
        assert_eq!(
            items[0].description,
            "Some users report a blue screen after installing."
        );
        assert_eq!(items[0].categories, ["Windows", "Bugs"]);
    }

    #[test]
    fn parses_atom_entry() {
        let xml = r#"
    <feed>
      <entry>
        <title>PSA: latest patch breaks printing on shared printers</title>
        <link href="https://reddit.com/r/sysadmin/abc123" rel="alternate"/>
        <updated>2026-07-08T10:00:00Z</updated>
        <content type="html">Printing stopped working after the update.</content>
      </entry>
    </feed>
    "#;
        let items = parse_rss_items(xml);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].link, "https://reddit.com/r/sysadmin/abc123");
        assert_eq!(
            items[0].description,
            "Printing stopped working after the update."
        );
    }

    #[test]
    fn drops_unsafe_links() {
        let xml = r#"
    <rss><channel>
      <item>
        <title>Suspicious post</title>
        <link>javascript:alert(1)</link>
        <description>test</description>
      </item>
    </channel></rss>
    "#;
        let items = parse_rss_items(xml);
        assert_eq!(items.len(), 0);
    }

    #[test]
    fn empty_for_no_blocks() {
        assert!(parse_rss_items("<rss><channel></channel></rss>").is_empty());
    }

    #[test]
    fn classify_bsod_as_bug() {
        assert_eq!(
            classify_issue("Update causes BSOD", "device crashes on boot"),
            "Bug"
        );
    }

    #[test]
    fn classify_stopped_working_as_regression() {
        assert_eq!(
            classify_issue("Printing broken", "printer stops working after the update"),
            "Regression"
        );
    }

    #[test]
    fn classify_rollback_as_workaround() {
        assert_eq!(
            classify_issue("Fix for the issue", "workaround: uninstall the update"),
            "Workaround"
        );
    }

    #[test]
    fn classify_fallback_discussion() {
        assert_eq!(
            classify_issue("Just a general post", "nothing notable here"),
            "Discussion"
        );
    }

    #[test]
    fn classify_bug_before_regression() {
        assert_eq!(
            classify_issue("App crash", "the app crashes randomly"),
            "Bug"
        );
    }
}
