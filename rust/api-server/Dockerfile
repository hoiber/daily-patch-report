# Build context is the repo root (Railway convention, matching the other services).
# The Rust crate is standalone — no pnpm workspace deps — so it's copied from
# rust/api-server/ and built in isolation. Railway service settings: leave
# "Root Directory" unset (repo root) and set "Dockerfile Path" to
# rust/api-server/Dockerfile.

FROM rust:1.100.1-bookworm AS build
WORKDIR /app
COPY rust/api-server/ .
# The full bookworm image includes build-essential (gcc) — required because the `ring`
# crypto backend (rustls/reqwest/sqlx) compiles C/asm. The `-slim` image would fail here.
# --locked matches the pnpm --frozen-lockfile posture: fail if Cargo.lock is out of sync.
RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime
# ca-certificates for the HTTPS upstream fetches (NVD / CISA KEV / CVE.org / Red Hat / EPSS).
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /app/target/release/api-server /usr/local/bin/api-server

# PORT must be set as a variable on the Railway service (Railway does not inject it
# automatically just from generating a domain); src/main.rs requires it and refuses to
# start otherwise. sqlx migrations are embedded at compile time, so no files are needed
# at runtime.
EXPOSE 8080
CMD ["api-server"]
