# Vuln Watch

Personal CVE/threat feed tracker: watchlist your software, sync public
vulnerability feeds (CISA KEV, OSV.dev), and see what affects you,
prioritized by urgency. Runs locally; no paid APIs.

## Layout

- `core/` — library crate with all logic (models, DB, feed clients, matching)
- `server/` — thin Axum JSON API over `core`
- `web/` — React + Vite + TypeScript frontend (added in the final step)

## Status

Step 9 of 9: complete — core library, Axum API, and the React
frontend (Dashboard, Watchlist, asset detail).

## Build and run

### Quick start

`./run.sh` (or `./run.sh prod`) builds and starts both the backend
(127.0.0.1:3000) and the production frontend (http://localhost:4173),
opens the browser, and Ctrl+C stops everything. First run also copies
`.env.example` to `.env` and installs frontend dependencies.

`./run.sh dev` starts the backend (debug build) plus the Vite dev server
with hot reload at http://localhost:5173: frontend edits reload
automatically, Rust changes need a restart.

`./stop.sh` stops the app from any terminal (useful if a run was killed uncleanly).

```sh
cargo check   # fast compile check, no binary produced
cargo test    # offline tests; live-network tests are #[ignore]d (see below)
cargo clippy --all-targets -- -D warnings
cargo audit   # needs `cargo install cargo-audit --locked` once
cargo run -p vulnwatch-server   # serves the API on BIND_ADDR (default 127.0.0.1:3000)
```

At startup the server logs the resolved absolute database path and
bind address, warns loudly if the bind address is not loopback, and
applies migrations.

Local configuration lives in an untracked `.env` (copy
`.env.example`): `DATABASE_URL` (SQLite file) and `BIND_ADDR`.
The database file is created automatically if missing
(`create_if_missing`, on by design for a local tool — see Known
limitations).

Live tests (real network, never run by plain `cargo test`):

```sh
cargo test -p vulnwatch-core -- --ignored live
```

## Frontend (development)

Two terminals — backend first, then the Vite dev server (which
proxies `/api` to `http://127.0.0.1:3000`, so no CORS is involved):

```sh
cargo run -p vulnwatch-server   # terminal 1: API on 127.0.0.1:3000
cd web && npm install && npm run dev   # terminal 2: frontend on http://localhost:5173
```

Open <http://localhost:5173>.

### Frontend (test, type-check, and production build)

```sh
cargo run -p vulnwatch-server   # terminal 1: API on 127.0.0.1:3000
cd web && npm test && npm run typecheck && npm run build && npm run preview   # terminal 2
```

`npm run build` type-checks first; output lands in `web/dist/`
with the CSP meta tag injected by the build (see
`web/vite.config.ts`). `npm run preview` then serves that build
at <http://localhost:4173> and proxies `/api` to
`127.0.0.1:3000` with the same explicit `changeOrigin` Host
rewrite as the dev server — the page and the API are same-origin,
which the production CSP (`connect-src 'self'`) requires. Do not
serve `web/dist/` from a plain static host alone: the app calls
relative `/api/...` paths on its own origin, so it would call the
static host, not the Rust server (and cross-origin API calls are
blocked by the CSP anyway). Anything that presents `dist/` and
`/api` on one origin (preview, or a same-origin reverse proxy
forwarding `/` to `dist/` and `/api` to `127.0.0.1:3000`) works.

## Using the app

1. **Watchlist tab** — add what to watch: package name, ecosystem
   (dropdown), and an exact version. Edit or delete rows here;
   **Details** opens one asset's page with its matches.
2. **Dashboard → Sync now** — refreshes the KEV catalog, queries
   OSV for every asset, and shows a summary (new matches, newly
   fixed, failed assets, any KEV warning or per-asset errors).
   While a sync runs the button disables; a second click (or a
   second tab syncing) reports "a sync is already running".
3. **Dashboard table** — matches worst-first, with priority and
   status badges and a KEV marker where applicable. Filter by
   status (Active hides fixed/ignored; All/Fixed/Ignored show
   those) and optionally by one asset. Per row: **Acknowledge**,
   **Ignore**, or **Reopen** — only that row's buttons disable
   while its request runs; fixed rows have no actions (sync owns
   that state). CVE/GHSA ids link out to their advisories.
4. Re-sync any time: priorities refresh (e.g. a CVE entering KEV
   turns Critical), vanished matches move to Fixed, and your
   Acknowledge/Ignore choices survive.

## Screenshots

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dashboard-dark.png">
  <img alt="Vuln Watch dashboard: prioritized vulnerability matches with severity stats" src="docs/screenshots/dashboard-light.png">
</picture>

| Expanded advisory details | Watchlist |
| --- | --- |
| <img alt="Expanded advisory details showing CVSS vector, advisory dates, and fixed versions" src="docs/screenshots/dashboard-expanded-dark.png"> | <img alt="Watchlist of six watched packages with the add-asset form" src="docs/screenshots/watchlist-light.png"> |

| Asset detail | Mobile view |
| --- | --- |
| <img alt="Asset detail page for lodash with its active exposures" src="docs/screenshots/asset-detail-light.png"> | <img alt="Vuln Watch dashboard on a mobile screen in dark theme" src="docs/screenshots/dashboard-mobile-dark.png"> |

These screenshots use sample assets synced against the live OSV and CISA KEV feeds, so advisories, counts, and dates will change over time.

## How priority works

Each match gets one priority, decided by the first rule that applies
(`compute_priority` in `core/src/matcher.rs`):

1. **Critical** — the vulnerability is in CISA's Known Exploited
   Vulnerabilities (KEV) catalog (matched on its id or any alias).
   Actively exploited beats every severity label.
2. **High** — the advisory's severity label is `CRITICAL` or `HIGH`
   (case-insensitive). Other labels (`MODERATE`, `LOW`, missing, or
   unrecognized) fall through to the fix check.
3. **UpdateNow** — a fixed version exists for your package.
4. **Low** — none of the above.

Priorities are recomputed on every sync, so a CVE entering KEV
escalates its matches to Critical immediately. Matches sort by
priority, then by when they were first seen.

Duplicate feed records for the same issue (e.g. a GHSA record and a
PYSEC record sharing a CVE alias) are merged into one match, with
the merged facts fed through the rules above.

## API

Base URL: `http://127.0.0.1:3000`. All bodies are JSON. Field names
below are frozen as of Step 8 — the frontend (Step 9) is built
against exactly these shapes.

Conventions:

- Mutating requests (`POST`/`PUT`/`PATCH`) must send
  `Content-Type: application/json`, else **415**. This includes
  `POST /api/sync`, whose frontend sends a `{}` body solely to
  carry that header.
- The `Host` header must be `127.0.0.1:<port>` or
  `localhost:<port>` for the configured port, else **403**
  (missing Host: **400**). See Security.
- Request bodies are capped at 16 KiB (**413** beyond that);
  all routes except sync time out after 30 s (**408**).
- Errors are always `{"error": "..."}`: validation / malformed
  JSON / bad query params → **400**, missing or invalid fields →
  **422**, duplicate asset / sync already running → **409**, not
  found (including unmatched routes) → **404**, oversized body →
  **413**, anything unexpected → **500**. Every error message is
  short and generic — parser/driver internals are never returned
  (details are logged server-side only).

### Routes

**`GET /api/assets`** — watchlist, as a JSON array.

```json
[{"id":1,"name":"lodash","ecosystem":"npm","version":"4.17.20","notes":"","created_at":"2026-12-09T10:00:00Z"}]
```

**`POST /api/assets`** — create. → **201** with the created asset
(same shape as above). Duplicate name+ecosystem+version → **409**.

```json
{"name":"lodash","ecosystem":"npm","version":"4.17.20","notes":""}
```

**`PUT /api/assets/{id}`** — replace name/ecosystem/version/notes
(same body as POST). → **200** with the updated asset; **404** if
no such asset.

**`DELETE /api/assets/{id}`** — delete (its matches go with it).
→ **204**, empty body; **404** if no such asset.

**`POST /api/sync`** — refresh KEV, then re-query OSV for every
asset. Send `{}` with `Content-Type: application/json` (**415**
otherwise). → **200** with the report; **409** if a sync is already
running. No request timeout applies to this route, and a client
disconnect does not abandon a sync in progress. Example response:

```json
{"assets_ok":3,"assets_failed":0,"new_matches":2,"newly_fixed":1,"skipped_records":0,"kev_warning":null,"errors":[]}
```

**`GET /api/matches`** — matches joined with asset + vulnerability,
most urgent first. Optional `?asset_id=<id>` and `?status=<s>`
filters; with no `status`, only `new`/`acknowledged` are returned
(`fixed`/`ignored` hidden). One element:

```json
{"id":7,"asset_id":1,"vuln_id":"GHSA-xxxx-yyyy-zzzz","status":"new","priority":"High","first_seen":"2026-12-09T10:00:00Z","asset":{"id":1,"name":"lodash","ecosystem":"npm","version":"4.17.20","notes":"","created_at":"2026-12-09T10:00:00Z"},"vulnerability":{"id":"GHSA-xxxx-yyyy-zzzz","summary":"Prototype pollution","published":null,"modified":null,"severity":"HIGH","cvss_vector":null,"in_kev":false,"fixed_versions":["4.17.21"],"source":"osv","aliases":["CVE-2021-23337"]}}
```

**`GET /api/assets/{id}/matches`** — that asset's active matches
(same element shape); **404** for an unknown asset.

**`PATCH /api/matches/{id}`** — set status to `acknowledged`,
`ignored`, or `new`. → **200** with the updated match
(`{"id":7,"asset_id":1,"vuln_id":"GHSA-xxxx-yyyy-zzzz","status":"acknowledged","priority":"High","first_seen":"2026-12-09T10:00:00Z"}`).
`fixed` is rejected with **400**, and a match already `fixed`
cannot be moved out of that status via the API either — only
sync sets/clears it.

### JSON shapes

- **Asset**: `id`, `name`, `ecosystem`, `version`, `notes`,
  `created_at` (RFC 3339). Create/update bodies omit `id` and
  `created_at`.
- **MatchDetail**: flat `id`, `asset_id`, `vuln_id`, `status`,
  `priority`, `first_seen`, plus nested `asset` and `vulnerability`
  objects. **Vulnerability**: `id`, `summary`, `published`,
  `modified` (RFC 3339 or `null`), `severity` (label or `null`),
  `cvss_vector` (or `null`), `in_kev` (bool), `fixed_versions`
  (array), `source`, `aliases` (array).
- **Enums serialize as**: ecosystem → `"PyPI" | "npm" | "crates.io" |
  "Go"`; priority → `"Critical" | "High" | "UpdateNow" | "Low"`;
  match status → `"new" | "acknowledged" | "ignored" | "fixed"`.
- **SyncReport**: `assets_ok`, `assets_failed`, `new_matches`,
  `newly_fixed`, `skipped_records`, `kev_warning` (string or
  `null`), `errors` (array of strings).

## Security

Design notes consolidated from Steps 1–8:

- **Allow-list input validation.** Asset names/versions/notes are
  checked against explicit character allow-lists and length caps
  before they reach the DB or any feed (`NewAsset::validate`, and
  again at the DB layer). Spaces/constraints like `>=` in versions
  are rejected; OSV does the real version matching.
- **Parameterized SQL only.** Every query in `db.rs`/`matcher.rs`
  is a static string with `?` placeholders bound via sqlx — values
  are never formatted or concatenated into SQL text. The optional
  filters in `list_matches` bind `Option` values into constant
  clauses (`(? IS NULL OR m.asset_id = ?)`, status, active-only).
- **API browser-attack defenses (no auth).** The `Host` header
  must be `127.0.0.1:<port>` or `localhost:<port>` — a rebinding
  attacker's domain resolves to loopback but arrives with the
  wrong Host and is rejected (403) before routing. Mutating
  requests must send `Content-Type: application/json` (415
  otherwise): cross-site "simple requests" cannot use that type
  without a CORS preflight, and there is **no CORS layer**, so no
  other origin can read responses or send a well-formed write.
  Bodies are capped at 16 KiB and non-sync routes time out at
  30 s. Binding a non-loopback address logs a loud warning.
- **Errors never leak internals.** Unexpected failures return a
  generic `{"error": "internal server error"}`; the real cause is
  logged server-side only. Clients never see driver/SQL/network
  messages or local file paths. Extractor rejections (malformed
  JSON, missing fields, bad query params, oversized bodies,
  unmatched routes) likewise return generic `{"error": ...}` JSON
  at the same status code. Sync failures are logged raw
  server-side; `SyncReport.errors`/`kev_warning` carry generic
  per-asset messages (asset id/name/version only).
- **HTTPS-only HTTP client.** One shared reqwest client config:
  HTTPS only (redirects cannot downgrade to HTTP), rustls TLS,
  30 s total / 10 s connect timeouts, limited redirects, and
  streaming size caps enforced on bytes actually received — the
  `Content-Length` header is never trusted (16 MiB for KEV,
  32 MiB per OSV page, hard stop after 10 pages). If OSV still
  offers another page at that hard stop, the query is treated as
  failed — matches untouched — never applied as a partial scan.
- **Atomic KEV replace.** The KEV catalog is replaced in a single
  transaction, and empty catalogs are refused, so a failed or
  broken download can never wipe the last known-good list.
- **Scoped fixed-version extraction.** Fixed versions are read only
  from `affected[]` entries for the exact package/ecosystem being
  watched (with PEP 503 name normalization for PyPI, so
  `zope.interface` matches `zope-interface`). Sibling packages in
  the same advisory are ignored.
- **Failed queries change nothing.** A failed OSV query leaves that
  asset's matches untouched (in particular, nothing is marked
  Fixed); only a successful-but-empty answer does that.
- **Withdrawn records are skipped** and counted, never stored.
- **No `unwrap`/`expect`/`panic!`/`unsafe` in production code**
  (Step 7 grep pass): all hits are inside `#[cfg(test)]` modules;
  production paths return `AppError` or a documented fallback.
- **Secrets stay out of git.** `.env` and `*.db` files are
  gitignored; `Cargo.lock` is committed for reproducible builds.

## Known limitations

- **Exact versions only.** Assets pin one concrete version (no
  ranges); OSV decides whether that version is affected.
- **Sequential sync.** Assets are queried one at a time with a
  short delay — polite on the free APIs, slower on long watchlists.
- **Quadratic grouping.** Duplicate detection is O(n²) in the
  records per asset — fine at personal scale (tens of assets),
  worth revisiting only if result counts grow into the thousands.
- **Sticky representative for merged duplicates.** When duplicate
  feed records merge into one match, the match stays attached to
  the smallest member id that already has a match for that asset,
  so a smaller duplicate arriving later does not orphan your
  Acknowledge/Ignore choice or the original first-seen time.
  Limitation: if that sticky member disappears (e.g. withdrawn),
  the match flips to the new representative — the old match
  becomes Fixed and a new one starts; and if two already-matched
  records merge, only the smallest sticky id survives (the other
  becomes Fixed).
- **Git-hash fixed versions shown as-is.** Some feeds list a
  commit hash instead of a version number as the "fixed" version;
  it is displayed unchanged.
- **Severity from advisory labels, not computed CVSS.** OSV
  provides a text label (and a raw CVSS vector we keep for display);
  no numeric score is computed, and records without a label fall
  through to the fix check.
- **Shared advisory display fields.** Priority, `in_kev`,
  `severity`, and `fixed_versions` are stored per match, but
  `cvss_vector` and `vuln_aliases` are stored per `vuln_id` — so if
  two watched assets match the same advisory and a later asset's
  scan lacks a sibling duplicate record, the shared
  `cvss_vector`/alias set reflects the latest scanned asset.
- **`create_if_missing` database.** A missing SQLite file is
  created on startup — convenient locally, but a typo'd
  `DATABASE_URL` silently starts a fresh empty database.
- **Blocking sync request (frontend).** "Sync now" awaits the
  server's full sync and shows a loading state until the report
  returns (the server deliberately has no timeout on that route
  and keeps syncing even if the tab closes). On a large watchlist
  that button can spin for a while.
- **No auth; loopback by default.** The API defaults to binding
  `127.0.0.1` with no authentication (Host/Content-Type checks are
  a browser defense, not authentication). Binding anything else
  logs a loud warning — do not expose it to a network as-is. Note
  the Host check still accepts only `127.0.0.1`/`localhost` at the
  configured port, so a browser on another machine gets 403 even
  when the server is bound to a LAN address (a non-browser client
  can forge the Host header, which is exactly why there is no auth).
  A cross-site page cannot trigger `POST /api/sync`: it requires
  `Content-Type: application/json` (the frontend sends a `{}`
  body), which a simple cross-site request cannot send without a
  CORS preflight — and there is no CORS layer to approve one. A
  local non-browser client can still call it (there is no auth),
  so binding off loopback remains unsafe as noted above.
