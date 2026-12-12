# Rust rewrite

A faithful port of `artifacts/api-server` (and its `lib/` dependencies) to Rust, living in
`rust/api-server/` — a standalone crate outside the pnpm workspace. The React dashboard
(`artifacts/cve-dashboard`), the OpenAPI contract (`lib/api-spec/openapi.yaml`), and the
generated frontend client are **unchanged**; the Rust backend serves the exact same HTTP
contract, so the dashboard keeps working without modification.

Status: the full backend is ported and green (46 tests, including a fixture-replay contract
gate and a real-Postgres persistence test). What remains is the deployment cutover (see
"Phase 5" below).

## Why a separate crate

`rust/` sits at the repo root and is deliberately outside the pnpm workspace globs
(`artifacts/*`, `lib/*`, `lib/integrations/*`, `scripts`) so `pnpm install` ignores it. It
has its own `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml` (channel `1.100.1`), and
`migrations/`. Build output (`target/`) is gitignored.

## Build & test

```bash
cd rust/api-server
cargo build                       # compiles the binary (src/main.rs)
cargo test                        # 44 unit + contract gate + persistence round-trip
cargo fmt --check                 # CI gate
cargo clippy --all-targets -- -D warnings   # CI gate (deny warnings)
```

The persistence test (`tests/persistence.rs`) needs a Postgres reachable via `DATABASE_URL`;
it **skips** (doesn't fail) if none is reachable, matching the runtime's "Postgres is
optional" posture. Locally it defaults to `postgres://dpr:dpr@127.0.0.1:5433/dpr`.

CI: `.github/workflows/rust.yml` runs `fmt --check`, `clippy -D warnings`, and `test` (with
a Postgres 17 service) on pushes to `staging`/`main` and PRs, alongside the existing pnpm
pipeline in `ci.yml`.

## Module map (TS → Rust)

| TypeScript | Rust | Notes |
|---|---|---|
| `routes/cves.ts` | `src/nvd.rs`, `src/kev.rs` | NVD/KEV aggregation, extraction, enrichment, weekly/daily |
| `routes/cves.ts` (detection) | `src/platform.rs`, `src/severity.rs` | CPE/platform/device inference rule tables |
| `lib/epss.ts` | `src/epss.rs` | FIRST.org EPSS, batched + cached |
| `lib/cve-org.ts` | `src/cve_org.rs` | CVE.org SSVC/CWE enrichment |
| `lib/redhat.ts` | `src/redhat.rs` | Red Hat RHSA advisory enrichment |
| `lib/alerts.ts` | `src/alerts.rs` | Slack webhook alerts |
| `lib/cve-store.ts` | `src/cve_store.rs` | snapshot/change/search/trend (sqlx) |
| `lib/apple-store.ts` | `src/apple_store.rs` | Apple release persistence (sqlx) |
| `routes/patch-tuesday.ts` | `src/patch_tuesday.rs` | MSRC CVRF + RSS/Atom parser + classifier |
| `routes/apple-patches.ts` | `src/apple_patches.rs` | Apple formatter proxy + HTML scrape + scheduler |
| `lib/url-safety.ts`, `lib/metrics.ts` | `src/url_safety.rs`, `src/metrics.rs` | |
| `lib/validation.ts` + generated api-zod | `src/routes.rs` (hand-written serde) | 400/502 semantics |
| `lib/db` (Drizzle schema) | `migrations/0001_init.sql`, `src/db.rs` | optional `PgPool` |
| `app.ts` + `index.ts` | `src/routes.rs` (router), `src/main.rs` | background warm-up/refresh |

Dependency equivalents: Express 5 → **axum 0.8**; `fetch` → **reqwest**; Drizzle → **sqlx**
(runtime API, not compile-time-checked macros, so the crate builds without a live DB); pino →
**tracing**; the hand-rolled JS regexes → the **regex** crate; JS `Date`/time math → **chrono**.

## The contract gate

`tests/contract.rs` replays the *exact* fixtures from
`artifacts/api-server/src/test-support/fake-upstreams.ts` through a mock axum upstream and
asserts the same golden expectations as `artifacts/api-server/src/routes/routes.test.ts`:
sort order, KEV cross-reference, EPSS/SSVC/CWE enrichment, the 24h daily window, cache
no-re-hit, batched EPSS, and every 400-validation case (field named, value never echoed). If
a handler drifts from `openapi.yaml`, deserialization into the typed `CveEntry`/`KevEntry`
models fails here rather than in the dashboard.

## Key decisions & gotchas the port surfaced

- **Wire format is camelCase.** The `CveEntry`/`KevEntry` serde structs use
  `#[serde(rename_all = "camelCase")]` to match `openapi.yaml`; the nested NVD types
  (`cvssData`, `baseScore`, `cpeMatch`, …) needed the same treatment — missing it silently
  dropped `severity`/`cvssScore`/`platforms` to `null`. The contract gate caught this.
- **The `regex` crate has no backreferences or lookahead.** The Apple report scraper used
  `\1` and `(?=<br><br>|$)`. Rewrote it to match the anchor text with a plain CVE pattern
  (the source format guarantees href == link text) and consume the `<br><br>` terminator —
  behaviour identical, documented in `apple_patches.rs`.
- **`MutexGuard` isn't `Send`.** axum requires handler futures to be `Send`; holding a
  `std::sync::MutexGuard` across an `.await` fails to compile. Guard state is scoped to a
  block (or `tokio::sync::Mutex`/atomics are used) wherever an await follows.
- **Single-flight dedupe** (`weeklyFetchInFlight`/`kevFetchInFlight`) became a
  `tokio::sync::broadcast` leader/waiter pattern (type-aliased in `nvd.rs`/`kev.rs`) — the
  DoS defence against concurrent requests stampeding NVD.
- **`cvss_score` is `REAL` (float4), not `DOUBLE PRECISION`.** Drizzle's `real()` maps to
  Postgres `REAL`; sqlx maps `f64` to `FLOAT8`. Fixed with `Option<f32>` in the row type,
  converting to/from `f64` at the `CveEntry` boundary (matching the TS's float4 rounding).
  Caught only by the real-DB test.
- **`simpleHash` (Patch Tuesday dedup)** uses JS `Math.imul(31, h) + charCodeAt | 0`, ported
  as `i32::wrapping_mul`/`wrapping_add` over UTF-16 code units, with base-36 output.

## Phases

1. **Scaffold + contract gate** — axum skeleton, serde models, the pure platform/severity
   logic with unit tests, and the fixture-replay `tests/contract.rs`.
2. **Core aggregation** — `cves`/`kev`/`epss`/`cve-org`/`redhat`, alerts, single-flight,
   `/metrics`, background warm-up/refresh.
3. **Secondary sources** — `patch-tuesday` (CVRF + RSS/Atom parser + classifier) and
   `apple-patches` (HTML scrape + daily schedule), Postgres stubbed.
4. **Optional Postgres** — `db.rs` (sqlx pool + migrations), `cve_store`/`apple_store`,
   snapshot warm-up, alert-baseline seeding, real `changes`/`trend`/`search`, verified
   against a local PostgreSQL 17.
5. **Cutover** (not done) — see below.

## Phase 5 — deployment cutover (remaining work)

The backend is functionally complete; what's left is shipping it:

- Replace `artifacts/api-server/Dockerfile` (esbuild bundle + Node runtime) with a
  multi-stage Rust build: `cargo build --release` in a build stage, then copy the single
  static binary onto `debian:bookworm-slim` (or `scratch`). No `node_modules` at runtime —
  a genuine win over the current self-contained `dist/`.
- Keep the `railway.json` healthcheck (`/api/healthz`) and the "Root Directory = repo root,
  Dockerfile Path = `rust/api-server/Dockerfile`" layout. `PORT` stays the required env var.
- Run both backends side-by-side behind `cve-dashboard`'s `/api` proxy during verification,
  then flip the `api-server` Railway service's Dockerfile path. `main`/`production` follows
  `staging` only after it's verified.
- Replicate `DATABASE_URL` (optional) to the new service if Postgres persistence is wanted;
  everything still works without it.

## Notes

- The generated `lib/api-zod` / `lib/api-client-react` and the `codegen` drift check in
  `ci.yml` are untouched — the Rust backend preserves `openapi.yaml` verbatim, so the
  dashboard's typed client keeps working. If Rust-side types from the spec are ever wanted,
  `progenitor`/`openapi-generator` can generate them, but that's optional.
- `macOS caveat` and `minimumReleaseAge` (in `pnpm-workspace.yaml`) don't apply to the Rust
  crate; its supply-chain posture is `Cargo.lock` + pinned CI toolchain/action SHAs.
- Nothing is committed yet — the `rust/` tree and `.github/workflows/rust.yml` are untracked
  on the `rust-rewrite` branch.
