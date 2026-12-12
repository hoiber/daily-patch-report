use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::cve_org::CveOrgRecord;
use crate::epss::EpssScore;
use crate::models::{CveEntry, CvssEnrichment, KevEntry};

pub struct Cached<T> {
    pub value: T,
    pub expires_at: Instant,
}

impl<T> Cached<T> {
    pub fn fresh(&self) -> bool {
        Instant::now() < self.expires_at
    }
}

pub struct Cache {
    pub weekly: Mutex<Option<Cached<Vec<CveEntry>>>>,
    pub daily: Mutex<Option<Cached<Vec<CveEntry>>>>,
    pub kev: Mutex<Option<Cached<HashMap<String, KevEntry>>>>,
    pub kev_cvss: Mutex<Option<Cached<HashMap<String, CvssEnrichment>>>>,
    pub epss: Mutex<HashMap<String, Cached<Option<EpssScore>>>>,
    pub cve_org: Mutex<HashMap<String, Cached<Option<CveOrgRecord>>>>,
    pub redhat: Mutex<HashMap<String, Cached<Vec<String>>>>,
}

impl Cache {
    fn new() -> Self {
        Self {
            weekly: Mutex::new(None),
            daily: Mutex::new(None),
            kev: Mutex::new(None),
            kev_cvss: Mutex::new(None),
            epss: Mutex::new(HashMap::new()),
            cve_org: Mutex::new(HashMap::new()),
            redhat: Mutex::new(HashMap::new()),
        }
    }
}

static CACHE: OnceLock<Cache> = OnceLock::new();

pub fn cache() -> &'static Cache {
    CACHE.get_or_init(Cache::new)
}

pub fn ttl(ms: u64) -> Instant {
    Instant::now() + Duration::from_millis(ms)
}
