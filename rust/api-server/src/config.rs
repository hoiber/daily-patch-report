use std::sync::OnceLock;

#[derive(Debug, Clone)]
pub struct Config {
    pub nvd_base: String,
    pub cisa_kev_url: String,
    pub epss_base: String,
    pub cve_org_base: String,
    pub redhat_base: String,
    pub nvd_api_key: Option<String>,
}

impl Config {
    pub fn from_env() -> Self {
        fn get(key: &str, default: &str) -> String {
            std::env::var(key).unwrap_or_else(|_| default.to_string())
        }
        Self {
            nvd_base: get("NVD_BASE_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0"),
            cisa_kev_url: get(
                "CISA_KEV_URL",
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            ),
            epss_base: get("EPSS_BASE_URL", "https://api.first.org/data/v1/epss"),
            cve_org_base: get("CVE_ORG_BASE_URL", "https://cveawg.mitre.org/api/cve"),
            redhat_base: get("REDHAT_BASE_URL", "https://access.redhat.com/hydra/rest/securitydata/cve.json"),
            nvd_api_key: std::env::var("NVD_API").ok().filter(|s| !s.is_empty()),
        }
    }
}

static CONFIG: OnceLock<Config> = OnceLock::new();

pub fn config() -> &'static Config {
    CONFIG.get_or_init(Config::from_env)
}
