use serde::{Deserialize, Serialize};

use crate::severity::Severity;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Platform {
    #[serde(rename = "Windows")]
    Windows,
    #[serde(rename = "macOS")]
    MacOS,
    #[serde(rename = "Linux")]
    Linux,
    #[serde(rename = "iOS")]
    IOS,
    #[serde(rename = "Android")]
    Android,
    #[serde(rename = "Network")]
    Network,
    #[serde(rename = "Server")]
    Server,
    #[serde(rename = "Cloud")]
    Cloud,
    #[serde(rename = "Browser")]
    Browser,
    #[serde(rename = "Firmware")]
    Firmware,
    #[serde(rename = "Other")]
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DeviceType {
    #[serde(rename = "Endpoint")]
    Endpoint,
    #[serde(rename = "Endpoint VM")]
    EndpointVm,
    #[serde(rename = "Server")]
    Server,
    #[serde(rename = "Network")]
    Network,
    #[serde(rename = "Cloud")]
    Cloud,
    #[serde(rename = "Mobile")]
    Mobile,
    #[serde(rename = "Other")]
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Exploitation {
    None,
    Poc,
    Active,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Automatable {
    Yes,
    No,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TechnicalImpact {
    Partial,
    Total,
}

/// Mirrors `#/components/schemas/CveEntry` in lib/api-spec/openapi.yaml.
/// Field names are camelCase on the wire; serde derives that from snake_case.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CveEntry {
    pub cve_id: String,
    pub description: String,
    pub published_date: String,
    pub last_modified_date: String,
    pub severity: Option<Severity>,
    pub cvss_score: Option<f64>,
    pub cvss_vector: Option<String>,
    pub epss_score: Option<f64>,
    pub epss_percentile: Option<f64>,
    pub ssvc_exploitation: Option<Exploitation>,
    pub ssvc_automatable: Option<Automatable>,
    pub ssvc_technical_impact: Option<TechnicalImpact>,
    pub has_known_patch: bool,
    pub is_known_exploited: bool,
    pub affected_products: Vec<String>,
    pub patch_urls: Vec<String>,
    pub references: Vec<String>,
    pub vendor: Option<String>,
    pub cwe_ids: Vec<String>,
    pub platforms: Vec<Platform>,
    pub device_type: DeviceType,
}

/// Mirrors `#/components/schemas/KevEntry`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KevEntry {
    pub cve_id: String,
    pub vendor_project: String,
    pub product: String,
    pub vulnerability_name: String,
    pub date_added: String,
    pub short_description: String,
    pub required_action: String,
    pub due_date: String,
    pub known_ransomware_campaign_use: String,
    pub notes: Option<String>,
    pub severity: Option<Severity>,
    pub cvss_score: Option<f64>,
    pub patchable: bool,
    pub platforms: Vec<Platform>,
    pub device_type: DeviceType,
}

/// `CveEntry` + `kevDetails`, per `#/components/schemas/CveDetail`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveDetail {
    #[serde(flatten)]
    pub entry: CveEntry,
    #[serde(rename = "kevDetails")]
    pub kev_details: Option<KevEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthStatus {
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
}

/// severity + cvssScore pair attached to a KEV entry, enriched from NVD's hasKev query.
#[derive(Debug, Clone, Copy)]
pub struct CvssEnrichment {
    pub severity: Option<Severity>,
    pub cvss_score: Option<f64>,
}

/// A tracked-field change (mirrors `#/components/schemas/CveChange`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CveChange {
    pub cve_id: String,
    pub field: String,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
    pub changed_at: String,
}

/// Per-day severity counts (mirrors `#/components/schemas/DailyTrend`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrendBucket {
    pub date: String,
    pub total: i64,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
}

/// `#/components/schemas/VendorCount`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VendorCount {
    pub vendor: String,
    pub count: i64,
}

/// `#/components/schemas/CveSummary`: counts over the last 24h of CVEs.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CveSummary {
    pub report_date: String,
    pub total_new: i64,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub patched: i64,
    pub unpatched: i64,
    pub known_exploited: i64,
    pub new_kev_entries: i64,
    pub top_vendors: Vec<VendorCount>,
}

/// `#/components/schemas/PlatformGroup`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformGroup {
    pub platform: Platform,
    pub total: i64,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub patched: i64,
    pub unpatched: i64,
    pub known_exploited: i64,
    pub top_cves: Vec<CveEntry>,
}

/// `#/components/schemas/WeeklyDigest`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WeeklyDigest {
    pub start_date: String,
    pub end_date: String,
    pub total_cves: i64,
    pub critical: i64,
    pub high: i64,
    pub patched: i64,
    pub known_exploited: i64,
    pub platform_groups: Vec<PlatformGroup>,
    pub daily_trend: Vec<TrendBucket>,
}
