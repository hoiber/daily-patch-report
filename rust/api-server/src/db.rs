//! Optional Postgres via sqlx. Mirrors lib/db: `db`/`pool` are `None` without
//! `DATABASE_URL`, and every consumer degrades gracefully.

use std::sync::OnceLock;
use std::time::Duration;

use sqlx::postgres::{PgPool, PgPoolOptions};

static POOL: OnceLock<Option<PgPool>> = OnceLock::new();

/// Initialize the pool from `DATABASE_URL`. A no-op (leaves it `None`) when the var is
/// unset or the connection/migration fails — Postgres is deliberately optional.
pub async fn init() {
    let url = std::env::var("DATABASE_URL").ok().filter(|s| !s.is_empty());
    let pool = match url {
        Some(url) => match PgPoolOptions::new()
            .max_connections(5)
            .acquire_timeout(Duration::from_secs(5))
            .connect(&url)
            .await
        {
            Ok(pool) => {
                if let Err(e) = sqlx::migrate!("./migrations").run(&pool).await {
                    tracing::warn!("DB migrations failed: {e}");
                }
                Some(pool)
            }
            Err(e) => {
                tracing::warn!(
                    "Failed to connect to Postgres (continuing without persistence): {e}"
                );
                None
            }
        },
        None => None,
    };
    let _ = POOL.set(pool);
}

/// The shared pool, or `None` when Postgres isn't configured. `PgPool` is cheap to clone.
pub fn pool() -> Option<PgPool> {
    POOL.get().and_then(|p| p.clone())
}

/// Whether Postgres is configured — the sole gate other modules should check.
pub fn is_configured() -> bool {
    POOL.get().and_then(|p| p.as_ref()).is_some()
}
