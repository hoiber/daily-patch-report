# AGENTS.md

Guidance for AI coding agents working in this repo. `CLAUDE.md` has the full
architecture, env-var reference and deployment notes; `MERGING.md` covers
feature-branch → `staging` merges; `threat_model.md` is the security posture.
Read the relevant one before non-trivial changes. This file is the short version.

## What this is

CVE / vulnerability reporting app, pnpm monorepo (TypeScript, Node 24):

- `artifacts/api-server` — Express 5 API; live aggregator (NVD, CISA KEV, MSRC,
  CVE.org, Red Hat, EPSS, RSS feeds) with in-memory caches. Postgres is optional.
- `artifacts/cve-dashboard` — React/Vite dashboard; the only public service.
  Proxies `/api/*` to `api-server` over Railway's private network.
- `artifacts/mockup-sandbox` — dev-only component playground, not deployed.
- `lib/api-spec` — `openapi.yaml`, the single source of truth for the API.
- `lib/api-zod`, `lib/api-client-react` — **generated** from `openapi.yaml`.
- `lib/db` — Drizzle + Postgres; `db`/`pool` are `null` without `DATABASE_URL`.
- `scripts` — standalone `tsx` scripts, outside the build/deploy graph.

## Commands

Use **pnpm only** (the `preinstall` hook rejects npm/yarn).

```bash
pnpm install --frozen-lockfile
pnpm run typecheck                                  # libs (tsc --build) + each artifact/scripts
pnpm --filter @workspace/api-server run test        # only package with tests (tsx --test)
pnpm run build                                      # typecheck + build everything
pnpm --filter @workspace/api-spec run codegen       # regenerate api-zod + api-client-react
pnpm --filter @workspace/api-server run dev         # needs PORT
pnpm --filter @workspace/cve-dashboard run dev      # needs PORT and BASE_PATH
pnpm --filter @workspace/db run push                # dev DB schema push only
```

Before calling work done, run what CI runs (`.github/workflows/ci.yml`):
typecheck, api-server tests, build, codegen drift check (`codegen` must leave
`lib/api-zod` and `lib/api-client-react` unchanged), `pnpm audit --audit-level critical`.

## Rules

- **API changes:** edit `lib/api-spec/openapi.yaml`, then run `codegen` and commit
  the generated output. Never hand-edit anything under a `generated/` folder, and
  don't hand-write Zod shapes in `api-zod`.
- **Validation and errors:** validate params with `parseRequest()` (`lib/validation.ts`)
  using the generated schemas. Bad input → `400` naming the field(s), never echoing values.
  Upstream failures → generic `502`; never reflect raw upstream errors to clients.
- **Postgres is optional:** always null-check `db`/`pool`; every feature must work without
  `DATABASE_URL`.
- **Caches:** each route file has its own private `Map` TTL cache; they aren't shared.
  Don't add code paths that fan out to NVD per request (DoS is the main threat, and
  NVD is rate-limited to 1 req/6 s without `NVD_API`).
- **Supply chain:** don't remove or lower `minimumReleaseAge: 1440` in
  `pnpm-workspace.yaml`. Exceptions go in `minimumReleaseAgeExclude` and come out
  again once the window passes. With `autoInstallPeers: false`, list peer deps explicitly.
- **macOS caveat:** workspace `overrides` strip `darwin-arm64` native binaries, so
  `pnpm install`/`add` on a Mac breaks `tsx`, `vite` and builds locally
  (`@esbuild/darwin-arm64 could not be found`). Run installs and builds on
  linux-x64 (CI, Docker) instead, and don't "fix" this by removing the overrides.
- **CI actions** are pinned to commit SHAs; when bumping one, update the SHA and the
  trailing tag comment together.
- **Secrets:** never commit `.env*` files or webhook URLs (`ALERT_WEBHOOK_URL` is a secret).

## Branches and releases

- `staging` → Railway staging (auto-deploy); `main` → production, fast-forwarded from
  `staging` only after verification. Work lands on `staging` (or a feature branch) first.
- Version is `YYMM.N`: stored as `YYMM.N.0` in every `package.json`, shown as `YYMM.N` in
  `artifacts/cve-dashboard/src/lib/release-notes.ts` (`APP_VERSION` + a `RELEASE_NOTES`
  entry). Bump them all in one commit. See `MERGING.md`.
- Railway environments share nothing (env vars, Postgres schema); replicate new vars
  and schema per environment. Use `railway service redeploy`, not `restart`, to pick
  up new env vars.
