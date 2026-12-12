use api_server::build_router;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let raw_port =
        std::env::var("PORT").expect("PORT environment variable is required but was not provided.");
    let port: u16 = raw_port
        .parse()
        .unwrap_or_else(|_| panic!("Invalid PORT value: \"{raw_port}\""));

    let app = build_router();
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port))
        .await
        .expect("failed to bind");
    tracing::info!(port, "Server listening");

    // Initialize the optional Postgres pool before the background warm-up runs (so the
    // snapshot warm-up + alert-baseline seeding can use it).
    api_server::db::init().await;

    // Warm the weekly CVE cache in the background (after the server is ready, so a cold
    // start doesn't pay the NVD fetch on the first request), then keep it warm on a
    // recurring interval — mirrors index.ts.
    tokio::spawn(api_server::nvd::warm_weekly_cache());
    tokio::spawn(api_server::apple_patches::warm_apple_patches());
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(61 * 60));
        loop {
            interval.tick().await;
            api_server::nvd::refresh_cve_cache().await;
        }
    });

    axum::serve(listener, app).await.expect("server error");
}
