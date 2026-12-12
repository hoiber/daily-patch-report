pub mod alerts;
pub mod apple_patches;
pub mod apple_store;
pub mod cache;
pub mod config;
pub mod cve_org;
pub mod cve_store;
pub mod db;
pub mod epss;
pub mod http;
pub mod kev;
pub mod metrics;
pub mod models;
pub mod nvd;
pub mod patch_tuesday;
pub mod platform;
pub mod redhat;
pub mod routes;
pub mod severity;
pub mod url_safety;

pub use routes::router;

pub fn build_router() -> axum::Router {
    routes::router()
}
