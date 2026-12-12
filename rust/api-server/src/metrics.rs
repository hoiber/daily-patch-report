use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use chrono::Utc;

struct Metrics {
    counters: Mutex<HashMap<String, u64>>,
    gauges: Mutex<HashMap<String, String>>,
}

static METRICS: OnceLock<Metrics> = OnceLock::new();

fn metrics() -> &'static Metrics {
    METRICS.get_or_init(|| Metrics {
        counters: Mutex::new(HashMap::new()),
        gauges: Mutex::new(HashMap::new()),
    })
}

pub fn increment(key: &str) {
    let mut counters = metrics().counters.lock().unwrap();
    *counters.entry(key.to_string()).or_insert(0) += 1;
}

pub fn get_counter(key: &str) -> u64 {
    *metrics().counters.lock().unwrap().get(key).unwrap_or(&0)
}

pub fn all_counters() -> HashMap<String, u64> {
    metrics().counters.lock().unwrap().clone()
}

pub fn set_gauge(key: &str, value: &str) {
    metrics()
        .gauges
        .lock()
        .unwrap()
        .insert(key.to_string(), value.to_string());
}

pub fn get_gauge(key: &str) -> Option<String> {
    metrics().gauges.lock().unwrap().get(key).cloned()
}

pub fn record_cache_hit(key: &str) {
    increment(&format!("cache.hit.{key}"));
}

pub fn record_cache_miss(key: &str) {
    increment(&format!("cache.miss.{key}"));
}

fn now_iso() -> String {
    Utc::now().to_rfc3339()
}

pub fn record_fetch_success(source: &str) {
    set_gauge(&format!("lastFetch.{source}"), &now_iso());
    metrics()
        .gauges
        .lock()
        .unwrap()
        .remove(&format!("lastError.{source}"));
}

pub fn record_fetch_error(source: &str, message: &str) {
    let value = format!(
        "{{\"message\":\"{}\",\"at\":\"{}\"}}",
        message.replace('"', "\\\""),
        now_iso()
    );
    set_gauge(&format!("lastError.{source}"), &value);
}
