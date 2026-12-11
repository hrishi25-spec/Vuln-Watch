# Vuln Watch — Comprehensive Project Audit, Code Review & Remediation Guide

- **Baseline Audit Commit:** `7fd1717` (`main`)
- **Post-Fix Review Commit:** `1696a0a` (`"Updates"`, `21 files changed, 1267 insertions(+), 345 deletions(-)`)
- **Document Scope:** Complete record of:
  1. The baseline project audit on commit `7fd1717` (`F-01`–`F-14`), trust-boundary verification, and reconciliation against `docs/REVIEW.md` (`VW-01`–`VW-24`).
  2. Live verification results and commit-level code review of `1696a0a` (verifying which baseline findings resolved cleanly vs partially).
  3. Post-`1696a0a` review findings (`R-01`–`R-06` plus remaining `F-14` coverage gaps) with step-by-step remediation instructions, unified diffs, new regression tests, and verification checklists.
- **Execution Policy:** Read-only code inspection + non-modifying local checks (`cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked --workspace`, `cargo audit --no-fetch`, `npm --prefix web run typecheck`, `npm --prefix web audit`). Only `docs/audit.md` was modified.

---

## 1. Executive Summary & Live Status (`7fd1717` -> `1696a0a`)

Vuln Watch is a disciplined, security-conscious personal CVE/KEV tracker split into three cleanly bounded layers:
1. **`core/` (`vulnwatch-core`)** — HTTP-agnostic domain models, input validation, SQLite persistence/migrations, CISA KEV + OSV.dev clients, priority rules, deterministic duplicate merging, and sync orchestration.
2. **`server/` (`vulnwatch-server`)** — Thin Axum 0.8 JSON API enforcing localhost-only browser-attack protections (`Host` allow-list, JSON `Content-Type` gate, no CORS, 16 KiB body limit, 30 s request timeout on non-sync routes, sanitized error envelope, graceful shutdown).
3. **`web/` (`vulnwatch-web`)** — React 19 + TypeScript + TanStack Query v5 + Tailwind CSS v4 + Vite 8 SPA served same-origin with `/api` proxied to `VITE_API_TARGET` (default `http://127.0.0.1:3000`).

```mermaid
flowchart LR
    UI["web/ (React 19 + Vite :5173/:4173)"] -->|"Same-origin /api (proxy changeOrigin: true, VITE_API_TARGET)"| API["server/ (Axum localhost)"]
    API -->|"Host allow-list (+[::1], local_addr), 16KiB cap, JSON CT, 30s timeout (except /api/sync)"| CORE["core/ (vulnwatch-core)"]
    CORE -->|"sqlx 0.9 (WAL, foreign_keys=ON, 5s busy_timeout)"| DB[("SQLite (vulnwatch.db)")]
    CORE -->|"HTTPS-only, rustls, 10s/30s timeouts, 16MiB stream cap"| KEV["CISA KEV JSON"]
    CORE -->|"HTTPS-only, rustls, 32MiB/page, 64MiB total, 10 pages max"| OSV["OSV.dev POST /v1/query"]
```

### Verified Command Results (`7fd1717` vs `1696a0a`)

| Check | Baseline (`7fd1717`) | Post-Fix (`1696a0a`) | Latest Observed Output (`1696a0a`) |
| --- | --- | --- | --- |
| `cargo fmt --check` | **FAIL (exit 1)** (`core/src/db.rs:L1218, L1258, L1276`) | **PASS (exit 0)** | Clean across workspace, zero formatting drift. |
| `cargo clippy --locked --all-targets -- -D warnings` | **PASS (exit 0)** | **PASS (exit 0)** | Clean across workspace, zero warnings. |
| `cargo test --locked --workspace` | **PASS (exit 0)** (`72` core + `16` server; `3` ignored) | **PASS (exit 0)** | `vulnwatch-core`: `77 passed; 0 failed; 3 ignored` (live network tests); `vulnwatch-server`: `16 passed; 0 failed; 0 ignored`; doc-tests: `0`. |
| `cargo audit --no-fetch` | **PASS (exit 0)** (251 deps / 1,629 advisories; 1 allowed warning) | **PASS (exit 0)** | Scanned 253 dependencies against 1,641 cached advisories: **0 vulnerabilities**, 1 allowed warning (`RUSTSEC-2026-0543`: `chrono 0.4.45` unmaintained, no fixed upgrade; required transitively by `sqlx`). |
| `npm --prefix web run typecheck` (`tsc --noEmit`) | **PASS (exit 0)** | **PASS (exit 0)** | Clean strict TypeScript check (`exit 0`). |
| `npm --prefix web audit` | **PASS (exit 0)** (`found 0 vulnerabilities`, sandboxed) | **PASS (exit 0)** | Reported `found 0 vulnerabilities` (ran inside sandbox; re-run with full network access in CI/local shell to verify live registry advisories). |

**Bottom line on `1696a0a`:** All **13 original remediation targets (`F-01`–`F-13`)** were addressed, formatting passes, test count rose from `88` to `93` passing automated tests (`+5` in `vulnwatch-core`), and zero Critical/High security issues exist. However, reviewing `1696a0a` uncovered **1 documentation-contract regression (`R-01` — two `.expect(...)` calls in production code)**, **2 subtle concurrency/race edge cases (`R-02` `list_matches` snapshot skew; `R-03` mid-sync asset edit/delete handling)**, **1 quadratic scan/allocation in CVSS merge (`R-04`)**, **1 IPv6 loopback mismatch in `run.sh` (`R-05`)**, and **4 minor polish/test-hygiene items (`R-06` + open `F-14` coverage gaps)**.

**Resolution update (`2cfaa8d` and follow-ups):** `R-01`–`R-05` and `R-06a`–`R-06c` are **resolved** in `2cfaa8d`, as are the `kev.rs` streamed-cap test and the `server` 408-timeout test from `R-06d`/`F-14`. Post-`2cfaa8d` work in the current working tree completes `R-06d`/`F-14` with the frontend Vitest suite (`App.test.tsx`, `MatchTable.test.tsx`, `Dashboard.test.tsx`, `Watchlist.test.tsx`) along with follow-up hardening (`kev.rs` `.no_proxy()` and `StatusCode::OK` checks, `osv.rs` ID/summary/alias trimming, `MatchTable` per-row pending/error guards and desktop expand toggle, `Dashboard` placeholder-data and empty-state guards, `Watchlist` confirm-delete hover contrast and mutation cache-settle fixes, and `run.sh`/`stop.sh` proxy/matcher guards).

---

## 2. Prior Review Reconciliation (`docs/REVIEW.md`)

`docs/REVIEW.md` (dated `2026-12-09`) recorded 24 items (`VW-01`–`VW-24`) prior to git initialization. Status across `7fd1717` and `1696a0a`:
- **`VW-01`–`VW-07`, `VW-09`–`VW-18`, `VW-20`, `VW-22`–`VW-24`:** Verified fixed and covered by `core` (`77` unit tests) and `server` (`16` integration tests). `web/dist/index.html` places `<meta http-equiv="Content-Security-Policy">` immediately inside `<head>`, `vite.config.ts` sets `changeOrigin: true`, `server` scrubs all extractor rejections via `jsonify_error_responses`, `db::update_match_status` enforces `status != 'fixed'` atomically in SQL, and `matcher` implements sticky representatives.
- **`VW-08` (originally `skipped` -> Fixed in `1696a0a` under `F-03`):** Per-response byte caps already existed (`16 MiB` KEV, `32 MiB`/page and `64 MiB` total OSV), and `1696a0a` eliminated the intermediate `serde_json::Value` DOM double-parse in `kev.rs` and `osv.rs`. Individual string field lengths other than `summary` (500 chars) remain unbounded under overall response byte caps.
- **`VW-19` (originally `deferred` -> Mostly Fixed):** `Dashboard.tsx` already uses `placeholderData: keepPreviousData` and `AbortSignal` threading (`web/src/api.ts`). `1696a0a` added 4xx-aware `QueryClient` retries (`web/src/main.tsx:L33-L44`) and lifted sync state to `web/src/App.tsx:L33-L65` (`F-04`/`F-09`). **Remaining gap:** no frontend test runner or component tests exist (`web/package.json` only defines `dev`, `build`, `preview`, `typecheck` — tracked under `F-14`).
- **`VW-21` (originally `skipped` -> Fixed in `1696a0a` under `F-02`):** `db::update_asset` (`core/src/db.rs:L237-L281`) now wraps updates in a transaction and deletes existing `matches` whenever `(name, ecosystem)` changes (retaining matches on `version`/`notes` edits so upgrades transition solved CVEs to `newly_fixed`). See **`R-03`** for mid-sync `PUT /api/assets/{id}` race hardening.

---

## 3. Security Posture & Trust Boundary Verification (Current at `1696a0a`)

| Trust Boundary | Mechanism & Source Location | Status at `1696a0a` |
| --- | --- | --- |
| **DB / SQL queries** | Static SQL strings with `?` binds in `core/src/db.rs` and `core/src/matcher.rs`; `PRAGMA foreign_keys = ON` per connection (`db.rs`). | **Sound.** (`R-02` snapshot race resolved in `2cfaa8d` — both `list_matches` queries share one transaction.) `list_matches` binds `Option` filters into constant SQL predicates (`core/src/db.rs:L624-L669`); `delete_orphan_vulnerabilities` uses `NOT IN (SELECT vuln_id FROM matches)` where `matches.vuln_id` is `NOT NULL`. Both `list_matches` queries now run inside one transaction on the same connection. |
| **HTTP -> Server boundary** | `require_local_host`, `is_json_content_type` (`server/src/main.rs:L260-L271`), `AllowedHosts` (`L331-L336`), `DefaultBodyLimit::max(16 * 1024)`, `TimeoutLayer` 30 s (excluded on `/api/sync`), no CORS layer, `listener.local_addr()` (`L631`), `shutdown_signal` (`L560-L581`). | **Sound.** Cross-origin `POST` simple requests fail `Content-Type: application/json` (`415`); preflighted methods fail without CORS headers (`405`); DNS rebinding fails `Host` (`403`); `[::1]:<port>` and ephemeral `:0` now work (`F-07`). The `shutdown_signal()` `.expect(...)` production hits (**`R-01`**) were removed in `2cfaa8d` (warn + pending fallback), restoring the zero-`expect` contract. `run.sh` now derives its connect host from `BIND_ADDR`, including `[::1]` (**`R-05`**, resolved in `2cfaa8d`). |
| **Error sanitization** | `ApiError::into_response`, `jsonify_error_responses` (`L308` drops `_body` zero-copy), `record_scan_outcome` (`core/src/matcher.rs:L730-L773`). | **Sound.** Client responses emit `{"error":"..."}` with generic messages; raw `sqlx`/`reqwest` causes stay in `tracing::error!`. `NewAsset::validate` echoes bounded user-supplied `name`/`version` strings in `Validation` errors (JSON-escaped, rendered as React text nodes). |
| **Server -> External feeds** | `kev::http_client`, `kev::read_body_capped` (`core/src/kev.rs:L84`), single-pass object check + `from_slice` (`kev.rs:L121-L127`, `osv.rs:L224-L230`), `osv::add_page_bytes` `checked_add` (`osv.rs:L369`), fixed HTTPS URLs. | **Sound.** `.https_only(true)` blocks `https -> http` redirect downgrades; no decompression features enabled in `reqwest`, so streamed byte caps defeat compressed/chunked payload bombs; truncated OSV pagination returns `Err` without marking matches `Fixed`. |
| **Browser / UI rendering** | Pure React JSX nodes; `SummaryText` (`web/src/ui.tsx`), `VulnerabilityId` regex guard (`web/src/MatchTable.tsx`), `cspMetaPlugin` (`web/vite.config.ts`). | **Sound.** Zero `dangerouslySetInnerHTML`. External links emit only for strict `CVE-*` / `GHSA-*` patterns (`encodeURIComponent`, `rel="noopener noreferrer"`). CSP `<meta>` precedes `<script>`/`<link>` in built HTML; reverse proxies serving `dist/` should still add HTTP `X-Frame-Options` / `frame-ancestors` and `X-Content-Type-Options: nosniff` headers. |
| **Secrets & Local State** | `.gitignore` ignores `.env`, `.env.*` (`!.env.example`), `*.db*`, `*.sqlite3*`, `/target`, `node_modules/`, `web/dist/`. | **Sound.** Secrets/DB stay untracked; `Cargo.lock` and `web/package-lock.json` are tracked. |

---

## 4. Baseline Audit Ledger (`7fd1717`) & `1696a0a` Resolution Status

All 14 findings (`F-01`–`F-14`) from the baseline audit of `7fd1717`, mapped to their verified status in `1696a0a`:

| ID | Severity | Area | Baseline Location (`7fd1717`) | Summary | Status at `1696a0a` |
| --- | --- | --- | --- | --- | --- |
| **F-01** | Medium | Core / Validation | `core/src/models.rs:L196-L211` | `NewAsset::validate` validated untrimmed `version`, inconsistent with `name` and `db.rs`. | **Resolved** (`core/src/models.rs:L196`, test `L364`). |
| **F-02** | Medium | Core / Data Integrity | `core/src/db.rs:L228-L247` | `update_asset` left stale `matches` attached after coordinate change. | **Resolved** (`core/src/db.rs:L237-L281`, test `L909-L961`; see **`R-03`** for mid-sync `PUT`). |
| **F-03** | Medium | Core / Memory & DoS | `core/src/kev.rs:L117-L127`, `core/src/osv.rs:L223-L231` | Double-parse via `serde_json::Value` DOM tree (up to 32 MiB/page JSON) just to check `.is_object()`. | **Resolved** (`kev.rs:L84, L121-L127`, `osv.rs:L224-L230, L369, L490-L498`). |
| **F-04** | Medium | Frontend / State | `web/src/App.tsx:L81-L97`, `web/src/Dashboard.tsx:L160-L223` | Tab switching unmounted `DashboardView`, losing sync spinner, `lastReport`, and errors. | **Resolved** (sync state/mutation lifted to `web/src/App.tsx:L33-L65, L121-L130`; view filter/search remain per-mount by design). |
| **F-05** | Low-Med | Core / Concurrency | `core/src/matcher.rs:L585-L689` | Deleting an asset mid-sync caused FK failure in `apply_scan_results`, incrementing `assets_failed`. | **Resolved** in `2cfaa8d` (`R-03`: `apply_scan_results_checked` + `sync_all` re-fetch; deleted/edited mid-sync assets skip cleanly with no report inflation). |
| **F-06** | Low-Med | Core / Deduplication | `core/src/matcher.rs:L235-L254`, `L351-L358` | Sticky representative included `fixed` rows equally with active `acknowledged`/`ignored` rows. | **Resolved** (`matcher.rs:L240-L259, L370-L386`, test `L1562-L1586`; see **`R-06c`** for test improvement). |
| **F-07** | Low-Med | Server / Networking | `server/src/main.rs:L339-L343`, `L622-L629` | `AllowedHosts` omitted `[::1]:<port>` and used `config.bind_addr` instead of `listener.local_addr()`. | **Resolved** (`server/src/main.rs:L331-L336, L631, L1039-L1042`; see **`R-05`** for `run.sh`). |
| **F-08** | Low | Core / Performance | `core/src/db.rs:L647-L675` | `list_matches` ran N+1 query for `vuln_aliases`. | **Resolved** in `2cfaa8d` (single bulk alias query, and both queries now share one transaction — `R-02`). |
| **F-09** | Low | Frontend / UX & Cache | `web/src/main.tsx:L29`, `AssetDetail.tsx`, `Watchlist.tsx`, `ui.tsx`, `Dashboard.tsx` | 3x 4xx retries, missing-asset match fetch, undismissable `deleteError`, stale `editingId`, mobile parity gaps, telemetry context. | **Resolved** (`main.tsx:L33-L44`, `AssetDetail.tsx:L38`, `Dashboard.tsx:L99-L163, L259-L272`, `Watchlist.tsx:L34-L111, L138, L198, L216-L226, L246-L248, L395`, `ui.tsx:L85-L124`; minor hover bug -> **`R-06b`**). |
| **F-10** | Low | Server / API Errors | `server/src/main.rs:L455` | `status_filter` error omitted `all`. | **Resolved** (`server/src/main.rs:L448`, test `L1119-L1122`). |
| **F-11** | Low | Core / Hygiene & Display | `core/src/db.rs`, `matcher.rs`, `osv.rs`, `Cargo.toml` | `cargo fmt` failure, string unique check, hidden sibling aliases/CVSS, `CVSS_V3` empty order, `tokio`/crate deps. | **Resolved** (`fmt` clean; `is_unique_violation` `db.rs:L171-L175`; merged aliases/CVSS `matcher.rs:L435-L477`; `CVSS_V3->V4->V2` `osv.rs:L282-L305`; `core` re-exports + `tokio` split; follow-ups `R-04`/`R-06a` resolved in `2cfaa8d`). SQLite case-sensitive asset `UNIQUE` remains intentional/noted. |
| **F-12** | Info | Cleanup / A11y / Ops | `server/src/main.rs`, `MatchTable.tsx`, `kev.rs` | Duplicate JSON CT check, discarded `to_bytes`, `Vec` alloc in CVE check, no graceful shutdown, `tabIndex={0}` on static badges, dead `sticky top-0`. | **Resolved** in `2cfaa8d` (the `R-01` `.expect` regression in `shutdown_signal()` replaced with warn + pending fallback; zero production `unwrap`/`expect`/`panic!`/`unsafe` hits outside `#[cfg(test)]`). |
| **F-13** | Info | Tooling / Scripts | `web/vite.config.ts`, `run.sh`, `stop.sh` | Vite proxy port hardcoded, `env_value()` quotes, `curl --max-time`, `CARGO_TARGET_DIR`, `stop.sh` ports. | **Resolved** in `2cfaa8d` (`R-05`: `BIND_ADDR` host+port parsing incl. `[::1]`/`0.0.0.0`/`[::]` connect-host mapping in `run.sh`; inline `# comment` stripping in `stop.sh`). |
| **F-14** | Info | Testing Coverage | `web/`, `core/src/kev.rs`, `server/src/main.rs` | No frontend tests, no mock-stream test for `kev::read_body_capped`, no 408 timeout integration test. | **Partially Resolved** (`kev.rs` streamed-cap mock test and `server` 408-timeout integration test added in `2cfaa8d`; frontend Vitest suite added after `2cfaa8d`, present in the working tree uncommitted). |

---

## 5. Archive of Baseline Audit Details & Original Fixes (`7fd1717` — Applied in `1696a0a`)

This section preserves the full baseline findings and remediation specs from `7fd1717` (implemented in `1696a0a`, with remaining follow-ups tracked in Section 6).

### 5.1 Core Baseline Findings (`F-01`, `F-02`, `F-03`, `F-05`, `F-06`, `F-08`, `F-11`)
- **`F-01` (Fixed in `core/src/models.rs:L196`, test `L364`):** `NewAsset::validate` trimmed `name` before validation, but previously validated `&self.version` untrimmed (`" 1.0.0 "` rejected despite `db.rs` storing trimmed values). Fixed by binding `let version = self.version.trim();` before length/character checks and extending `valid_new_assets_pass_validation` / `trimmed_values_are_stored`. *Note still open to consider:* `only_allowed` uses Unicode `char::is_alphanumeric()`, and `notes` rejects `\r` (CRLF) while allowing `\n` and `\t`.
- **`F-02` (Fixed in `core/src/db.rs:L237-L281`, test `L909-L961`):** `db::update_asset` previously updated `assets` in place without clearing old `matches` when package `name`/`ecosystem` changed. Fixed by opening a transaction, reading prior coordinates, deleting `matches WHERE asset_id = ?` on `(name, ecosystem)` change, and keeping matches on `version`/`notes`-only updates so version upgrades count newly solved CVEs as `newly_fixed`. Covered by `update_notes_or_version_keeps_matches_but_coordinate_change_clears_them`.
- **`F-03` (Fixed in `core/src/kev.rs:L84, L121-L127, L173-L186, L219-L220` & `core/src/osv.rs:L224-L230, L369, L490-L498`):** Replaced double-parse through `serde_json::Value` DOM trees with a single-pass leading non-whitespace byte check for `b'{'` followed directly by `serde_json::from_slice`; replaced `id.split('-').collect::<Vec<_>>()` with 4-tuple `.next()` pattern matching; switched `read_body_capped` overflow check to `chunk.len() > max_bytes - body.len()`; switched `osv::add_page_bytes` to `checked_add`. Covered by `non_object_roots_are_parse_errors` and `parse_rejects_garbage_instead_of_panicking`.
- **`F-05` (Partially Fixed in `core/src/matcher.rs:L355-L362, L1589-L1600`):** Added an `assets` existence check inside `apply_scan_results`'s transaction (`SELECT 1 FROM assets WHERE id = ?`) returning `Ok(ApplyOutcome::default())`, covered by `apply_for_deleted_asset_is_a_clean_noop`. Remaining gap documented in **`R-03`**.
- **`F-06` (Fixed in `core/src/matcher.rs:L240-L259, L370-L386, L1562-L1586`):** Split existing asset matches into `active_match_vuln_ids` (`status != "fixed"`) and `existing_match_vuln_ids`, and prioritized active sticky IDs before `fixed` sticky IDs inside `representative_id`. Minor test improvement documented in **`R-06c`**.
- **`F-08` (Partially Fixed in `core/src/db.rs:L680-L706`):** Replaced the per-row N+1 `vuln_aliases` query in `list_matches` with one bulk query accumulated into a `HashMap<String, Vec<String>>`. Remaining snapshot consistency bug documented in **`R-02`**.
- **`F-11` (Mostly Fixed across `core/`):** Fixed `cargo fmt` drift; replaced `.contains("UNIQUE constraint failed")` in `map_write_err` with typed `e.as_database_error().is_some_and(|d| d.is_unique_violation())` (`db.rs:L171-L175`); merged sibling group aliases into `vuln_aliases` and `merged_cvss` onto the representative (`matcher.rs:L435-L477`, tests `merged_aliases_and_cvss_land_on_representative` and `merged_facts_are_stored_on_the_match_for_display`); prioritized non-empty `CVSS_V3 -> CVSS_V4 -> CVSS_V2 -> any` in `osv.rs:L282-L305`; moved `tokio` `"macros"`/`"rt-multi-thread"` to `[dev-dependencies]` in `core/Cargo.toml` and re-exported `Client` and `SqlitePool` from `core/src/lib.rs` so `server/Cargo.toml` dropped direct `reqwest`/`sqlx` dependencies. Remaining cleanups: **`R-04`** and **`R-06a`**. Note: SQLite's `UNIQUE(name, ecosystem)` remains case-sensitive while OSV lookups match PyPI via PEP 503 and other ecosystems case-insensitively (accepted design choice unless normalized keys are desired later).

### 5.2 Server, Frontend & Script Baseline Findings (`F-04`, `F-07`, `F-09`, `F-10`, `F-12`, `F-13`)
- **`F-04` (Fixed in `web/src/App.tsx:L33-L65, L121-L130` & `Dashboard.tsx`):** Lifted `syncMutation`, `lastReport`, `syncInfo`, and `syncError` up to `App.tsx` so switching tabs preserves active sync state and completion reports.
- **`F-07` (Fixed in `server/src/main.rs:L331-L336, L631, L1039-L1042`):** Added `[::1]:<port>` to `AllowedHosts` and switched `build_router` / logging to `listener.local_addr().unwrap_or(config.bind_addr)` so `:0` ephemeral binds work. Covered in `bad_or_missing_host_is_rejected`.
- **`F-09` (Fixed in `web/src/main.tsx`, `AssetDetail.tsx`, `Dashboard.tsx`, `Watchlist.tsx`, `ui.tsx`):** Added 4xx-aware `QueryClient` retry (`main.tsx:L33-L44`); gated `AssetDetail` match query with `enabled: asset !== undefined` (`L38`); added `contextLabel` to `TelemetryStrip` (`Dashboard.tsx:L99-L163, L259-L272`); added `onDismiss` to `ErrorBanner` (`ui.tsx:L85-L124`, Watchlist `L246-L248`), stale-`editingId` reset `useEffect` (`Watchlist.tsx:L216-L226`), `nameInputRef` (`L138, L198`), shared `AssetRowActions` (`L34-L111`), and mobile editing highlight (`L395`). Minor contrast issue on Dismiss hover tracked in **`R-06b`**.
- **`F-10` (Fixed in `server/src/main.rs:L448, L1119-L1122`):** Updated `status_filter` validation error to list `all, new, acknowledged, ignored, fixed` and added `status_all_returns_matches_of_every_status`.
- **`F-12` (Fixed with Regression in `server/src/main.rs` & `web/src/MatchTable.tsx`):** Extracted `is_json_content_type` (`main.rs:L260-L271`); replaced discarded `to_bytes` read with `let (mut parts, _body) = response.into_parts();` (`L308`); removed `tabIndex={0}` on static badge `<span>`s (`MatchTable.tsx:L145-L185`) and dead `sticky top-0` on `<thead>` (`L343`); added `"signal"` feature (`server/Cargo.toml:L12`) and `.with_graceful_shutdown(shutdown_signal())` (`main.rs:L560-L581, L656-L658`). Introduced **`R-01`** via `.expect(...)` inside `shutdown_signal()`.
- **`F-13` (Partially Fixed in `web/vite.config.ts`, `run.sh`, `stop.sh`):** Added `VITE_API_TARGET` (`vite.config.ts:L59-L65`, `run.sh:L139`); added single-quote stripping to `env_value` (`run.sh:L119`), `${CARGO_TARGET_DIR:-./target}` (`L188`), `--max-time 5` (`L235`), `CARGO_TARGET_DIR` matching (`stop.sh:L50`), and `.env` port reading in `stop.sh` (`L65-L71`). Remaining IPv6 / script rough edges tracked in **`R-05`**.

---

## 6. Post-`1696a0a` Code Review Findings & Detailed Remediation Instructions

This section covers every remaining, partially fixed, or newly introduced issue observed in commit `1696a0a`.

| ID | Severity | Area | Current Location (`1696a0a`) | Summary |
| --- | --- | --- | --- | --- |
| **R-01** | **Low-Med** | Server / Panics & Docs Contract | `server/src/main.rs:L560-L581` (vs `README.md:L297-L299`) | `shutdown_signal()` uses `.expect(...)` twice in production code (the only production `unwrap`/`expect`/`panic!`/`unsafe` hits in the workspace). **Resolved** in `2cfaa8d`. |
| **R-02** | **Low-Med** | Core / Concurrency | `core/src/db.rs:L635-L706` | `list_matches` executes its main `matches` query and its `vuln_aliases` bulk query separately on `&SqlitePool` outside a transaction, creating a WAL snapshot race where aliases can silently disappear (`aliases: []`). **Resolved** in `2cfaa8d`. |
| **R-03** | **Medium** | Core / Concurrency & Sync Semantics | `core/src/matcher.rs:L355-L362, L684-L700, L754-L760` | `sync_all` sleeps 200 ms + queries OSV for mid-sync deleted assets, `record_scan_outcome` increments `assets_ok`/`skipped_records` for deleted assets, and mid-sync `PUT /api/assets/{id}` coordinate/version edits still get pre-edit OSV matches attached. **Resolved** in `2cfaa8d`. |
| **R-04** | **Low** | Core / Complexity | `core/src/matcher.rs:L451-L466` | `merged_cvss` allocates a `Vec<&str>` and performs an `O(\|vulns\|)` `.find(...)` scan per group member instead of one zero-alloc `min_by_key` pass over `group.member_indices`. **Resolved** in `2cfaa8d`. |
| **R-05** | **Low** | Tooling / IPv6 & Scripts | `run.sh:L128-L150, L192, L197, L237, L276, L285`; `stop.sh:L67` | `run.sh` hardcodes `127.0.0.1` instead of extracting host from `BIND_ADDR` (breaking `BIND_ADDR=[::1]:3000` even though `server` now allows `[::1]`), and `stop.sh` does not strip inline `# comments`. **Resolved** in `2cfaa8d`. |
| **R-06** | **Info** | Cleanup & Test Hygiene | `core/src/osv.rs:L285-L305`; `web/src/ui.tsx:L105`; `core/src/matcher.rs:L1562-L1586` | Four small items: (a) 4x duplicated `severity` filter/find chains in `osv.rs`, (b) invisible `hover:bg-danger-bg` inside `bg-danger-bg` on `ErrorBanner` Dismiss button, (c) `#[tokio::test]` on synchronous test + missing DB test in `matcher.rs`, and (d) remaining **`F-14`** test suite gaps. **Resolved (a–c)** in `2cfaa8d`; (d) backend tests resolved in `2cfaa8d`, frontend suite post-`2cfaa8d`. |

---

### [R-01] Production `.expect()` Calls in `shutdown_signal()` (`server/src/main.rs:L560-L581`) — Resolved in `2cfaa8d`

- **Root Cause & Contract Violation:**
  - `README.md:L297-L299` documents the invariant: *"No `unwrap`/`expect`/`panic!`/`unsafe` in production code (Step 7 grep pass): all hits are inside `#[cfg(test)]` modules; production paths return `AppError` or a documented fallback."*
  - A full workspace search confirms `server/src/main.rs:L564` (`.expect("failed to install Ctrl+C handler")`) and `server/src/main.rs:L570` (`.expect("failed to install SIGTERM handler")`) are the **only** hits outside `#[cfg(test)]` modules (`server/src/main.rs:L672+`, `core/src/matcher.rs:L775+`, `core/src/models.rs:L309+`, `core/src/osv.rs:L482+`, `core/src/kev.rs:L188+`, `core/src/db.rs:L790+`).
  - Simply replacing `.expect(...)` with `let _ = ...` would be a bug: inside `tokio::select!`, an `Err` branch returning `()` immediately would resolve `shutdown_signal()` and shut down the server on startup.
- **Fix Design (Recommended — Non-Panicking Fallback):**
  Match the `Result`, log a `tracing::warn!`, and await `std::future::pending::<()>()` on `Err` so a failed handler disables only that signal trigger without crashing or triggering premature shutdown. *(Alternative Option B: register signal handlers in `main()` before `axum::serve` and return `ExitCode::FAILURE` on setup error if you prefer failing fast over ignoring broken OS signals.)*
- **Exact Change (`server/src/main.rs`):**
```diff
--- a/server/src/main.rs
+++ b/server/src/main.rs
@@ -558,23 +558,31 @@
 /// connections and lets in-flight handlers finish instead of the
 /// process dying mid-request.
 async fn shutdown_signal() {
     let ctrl_c = async {
-        tokio::signal::ctrl_c()
-            .await
-            .expect("failed to install Ctrl+C handler");
+        match tokio::signal::ctrl_c().await {
+            Ok(()) => tracing::info!("shutdown signal (Ctrl+C) received"),
+            Err(e) => {
+                tracing::warn!(error = %e, "failed to install Ctrl+C handler; ignoring SIGINT");
+                std::future::pending::<()>().await;
+            }
+        }
     };
 
     #[cfg(unix)]
     let terminate = async {
-        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
-            .expect("failed to install SIGTERM handler")
-            .recv()
-            .await;
+        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
+            Ok(mut stream) => {
+                if stream.recv().await.is_some() {
+                    tracing::info!("shutdown signal (SIGTERM) received");
+                } else {
+                    std::future::pending::<()>().await;
+                }
+            }
+            Err(e) => {
+                tracing::warn!(error = %e, "failed to install SIGTERM handler; ignoring SIGTERM");
+                std::future::pending::<()>().await;
+            }
+        }
     };
     #[cfg(not(unix))]
     let terminate = std::future::pending::<()>();
 
     tokio::select! {
-        _ = ctrl_c => tracing::info!("shutdown signal (Ctrl+C) received"),
-        _ = terminate => tracing::info!("shutdown signal (SIGTERM) received"),
+        () = ctrl_c => {}
+        () = terminate => {}
     }
 }
```
- **Verification:** Re-run `rg -n "\.(unwrap|expect)\(|panic!|unsafe" core/src server/src` and confirm every match lies below each file's `#[cfg(test)]` line.

---

### [R-02] Cross-Query Snapshot Race in `db::list_matches` (`core/src/db.rs:L635-L706`) — Resolved in `2cfaa8d`

- **Root Cause:**
  `list_matches` executes two independent queries directly on `pool`:
  1. `L635-L672`: fetches joined `MatchDetailRow`s.
  2. `L682-L702`: fetches `vuln_aliases` using `WHERE va.vuln_id IN (SELECT DISTINCT m.vuln_id FROM matches m WHERE ...)` with the same filter bindings.
  In SQLite WAL mode across a multi-connection pool (`connect`), each query acquires its own read snapshot.
- **Failure Scenario:**
  1. Client calls `list_matches(pool, None, MatchStatusFilter::Active)`. Query 1 reads match `M` (`status = 'new'`, `vuln_id = 'GHSA-xyz'`).
  2. Between Query 1 and Query 2, `PATCH /api/matches/{id}` (`ignored`) or `sync_all` (`fixed`) commits, moving the only active match on `'GHSA-xyz'` out of `Active` (or a finished sync triggers `delete_orphan_vulnerabilities`, deleting `'GHSA-xyz'` aliases after asset deletion).
  3. Query 2 runs on the newer snapshot, excludes `'GHSA-xyz'` from the subquery, and `row_to_match_detail` returns `M` with `aliases: []` even though `GHSA-xyz` actually had aliases.
- **Instruction & Exact Change (`core/src/db.rs`):**
  Execute both queries inside a single `DEFERRED` transaction (`let mut tx = pool.begin().await...;`), binding both `.fetch_all(&mut *tx)` calls to `&mut *tx`, then `tx.commit().await...;` before assembling `details`. In SQLite WAL mode, a `DEFERRED` transaction that only runs `SELECT` statements acquires a consistent read snapshot on Query 1, holds that exact snapshot for Query 2, and takes zero write locks.
```diff
--- a/core/src/db.rs
+++ b/core/src/db.rs
@@ -627,12 +627,16 @@
     // the exact-status case, and a 0/1 flag for Active — so the SQL
     // text never changes and every value stays a bound parameter.
     // No string-built SQL, so no injection surface.
     let (status_param, active_only): (Option<String>, i64) = match status {
         MatchStatusFilter::All => (None, 0),
         MatchStatusFilter::Only(s) => (Some(s.as_str().to_string()), 0),
         MatchStatusFilter::Active => (None, 1),
     };
+    // Hold one WAL read snapshot across both queries so concurrent status
+    // transitions or cleanup between statements cannot drop aliases.
+    let mut tx = pool
+        .begin()
+        .await
+        .map_err(|e| AppError::Database(e.to_string()))?;
     let rows = sqlx::query_as::<_, MatchDetailRow>(
         "SELECT m.id AS match_id,
                 m.asset_id AS match_asset_id,
@@ -667,7 +671,7 @@
     .bind(&status_param)
     .bind(active_only)
     .bind(active_only)
-    .fetch_all(pool)
+    .fetch_all(&mut *tx)
     .await
     .map_err(|e| AppError::Database(e.to_string()))?;
 
@@ -697,13 +701,14 @@
         .bind(&status_param)
         .bind(active_only)
         .bind(active_only)
-        .fetch_all(pool)
+        .fetch_all(&mut *tx)
         .await
         .map_err(|e| AppError::Database(e.to_string()))?;
         for (vuln_id, alias) in alias_rows {
             alias_map.entry(vuln_id).or_default().push(alias);
         }
     }
+    tx.commit().await.map_err(|e| AppError::Database(e.to_string()))?;
 
     let mut details = Vec::with_capacity(rows.len());
```
- **Regression Test to Add (`core/src/db.rs`):** Add a test exercising an open write transaction / sequential status transition verifying that `list_matches` on a file-backed WAL DB never returns partial alias state for returned rows (or test `list_matches` against `db::connect` with WAL pool size > 1).

---

### [R-03] Mid-Sync Deleted / Edited Asset Race and Report Inflation (`core/src/matcher.rs`) — Resolved in `2cfaa8d`

- **Root Causes (`core/src/matcher.rs:L355-L362`, `L684-L700`, `L754-L760`):**
  1. **Wasted delay + network query on mid-sync `DELETE` (`L684-L700`):** `sync_all` snapshots `assets` at `L669`, then loops sleeping `SYNC_DELAY` (`200ms`) and calling `osv::query_osv_counted` without re-checking whether each asset still exists before hitting OSV.
  2. **False `assets_ok` / `skipped_records` inflation (`L360-L362`, `L754-L760`):** `apply_scan_results` returns `Ok(ApplyOutcome::default())` when `asset_exists.is_none()`, so `record_scan_outcome` unconditionally executes `report.skipped_records += query.skipped_records;` and `report.assets_ok += 1;` for a deleted asset that was skipped.
  3. **Mid-sync `PUT /api/assets/{id}` coordinate/version race (`L355-L362`, `L698`):** Suppose asset `id = 5` is edited from `lodash 4.17.20` to `axios 1.7.0` (or bumped to `4.17.21`) after `sync_all` starts:
     - If edited *before* `sync_all` reaches index `i`, `sync_all` queries OSV using the stale `(lodash, npm, 4.17.20)` snapshot!
     - Even if `sync_all` re-reads first, an edit *during* the OSV HTTP call still passes `SELECT 1 FROM assets WHERE id = ?` (`L355`) and attaches `lodash 4.17.20` CVEs onto `axios 1.7.0` — bypassing `F-02`'s stale-match protection.
- **Step-by-Step Fix Instructions:**
  1. Keep `pub async fn apply_scan_results` and `pub struct ApplyOutcome` backwards-compatible for existing callers (`server/src/main.rs` tests and `core/src/matcher.rs` unit tests) by adding a private `enum ApplyStatus { Applied(ApplyOutcome), Skipped }` and moving the transaction body into `async fn apply_scan_results_checked(...) -> Result<ApplyStatus, AppError>`. Have `pub async fn apply_scan_results` call `apply_scan_results_checked` and map `ApplyStatus::Skipped => ApplyOutcome::default()`.
  2. Inside `apply_scan_results_checked`'s transaction (`L355-L362`), replace `SELECT 1 FROM assets WHERE id = ?` with:
     ```rust
     let current: Option<(String, String, String)> = sqlx::query_as(
         "SELECT name, ecosystem, version FROM assets WHERE id = ?",
     )
     .bind(asset.id)
     .fetch_optional(&mut *tx)
     .await
     .map_err(db_err)?;
     let Some((db_name, db_eco, db_version)) = current else {
         return Ok(ApplyStatus::Skipped);
     };
     if db_name != asset.name
         || db_eco != asset.ecosystem.as_str()
         || db_version != asset.version
     {
         return Ok(ApplyStatus::Skipped);
     }
     ```
     *(A `notes`-only edit intentionally still applies because `name`, `ecosystem`, and `version` still match.)*
  3. In `record_scan_outcome` (`L754-L760`), call `apply_scan_results_checked` first and increment `report.skipped_records`, `report.assets_ok`, `report.new_matches`, and `report.newly_fixed` **only** on `Ok(ApplyStatus::Applied(outcome))`.
  4. In `sync_all` (`L680-L700`), before sleeping or querying OSV for each snapshotted `asset`, fetch `db::get_asset(pool, asset.id).await`:
     - `Err(AppError::NotFound(_))` -> `continue;` (no 200 ms sleep, no OSV HTTP request).
     - `Ok(current)` -> sleep `SYNC_DELAY` only if at least one OSV query already ran (`need_delay` bool), then query OSV and pass `&current` to `record_scan_outcome`.
     - `Err(e)` -> log `error = %e`, increment `report.assets_failed += 1`, and push a sanitized error message without touching matches.
- **Exact Change (`core/src/matcher.rs`):**
```diff
--- a/core/src/matcher.rs
+++ b/core/src/matcher.rs
@@ -306,6 +306,12 @@
     pub newly_fixed: usize,
 }
 
+#[derive(Debug, Clone, Copy, PartialEq, Eq)]
+enum ApplyStatus {
+    Applied(ApplyOutcome),
+    Skipped,
+}
+
 /// Fold one asset's OSV results into the DB, in ONE transaction:
 /// either the asset's vulnerabilities + matches all land, or (on any
 /// error) none of them do — dropping `tx` without commit rolls back.
@@ -339,7 +345,18 @@
     pool: &SqlitePool,
     asset: &Asset,
     vulns: &[Vulnerability],
 ) -> Result<ApplyOutcome, AppError> {
+    match apply_scan_results_checked(pool, asset, vulns).await? {
+        ApplyStatus::Applied(outcome) => Ok(outcome),
+        ApplyStatus::Skipped => Ok(ApplyOutcome::default()),
+    }
+}
+
+async fn apply_scan_results_checked(
+    pool: &SqlitePool,
+    asset: &Asset,
+    vulns: &[Vulnerability],
+) -> Result<ApplyStatus, AppError> {
     let db_err = |e: sqlx::Error| AppError::Database(e.to_string());
 
     // Grouping/merging is pure computation on borrowed records — do
@@ -349,17 +366,22 @@
 
     let mut tx = pool.begin().await.map_err(db_err)?;
 
-    // F-05: the asset may have been deleted after sync_all snapshotted
-    // it. Applying results for a missing asset would fail the FK on
-    // the first match insert and be reported as a failed asset; a
-    // deleted asset is simply skipped, cleanly.
-    let asset_exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM assets WHERE id = ?")
+    // R-03: verify both existence AND identical scan coordinates inside
+    // the transaction. A mid-sync DELETE or coordinate/version PUT must
+    // neither trigger an FK error nor attach stale-package matches.
+    let current: Option<(String, String, String)> = sqlx::query_as(
+        "SELECT name, ecosystem, version FROM assets WHERE id = ?",
+    )
         .bind(asset.id)
         .fetch_optional(&mut *tx)
         .await
         .map_err(db_err)?;
-    if asset_exists.is_none() {
-        return Ok(ApplyOutcome::default());
+    let Some((db_name, db_eco, db_version)) = current else {
+        return Ok(ApplyStatus::Skipped);
+    };
+    if db_name != asset.name
+        || db_eco != asset.ecosystem.as_str()
+        || db_version != asset.version
+    {
+        return Ok(ApplyStatus::Skipped);
     }
```
```diff
--- a/core/src/matcher.rs
+++ b/core/src/matcher.rs
@@ -583,7 +583,7 @@
     }
 
     tx.commit().await.map_err(db_err)?;
-    Ok(outcome)
+    Ok(ApplyStatus::Applied(outcome))
 }
```
```diff
--- a/core/src/matcher.rs
+++ b/core/src/matcher.rs
@@ -680,23 +680,37 @@
-    // `for (index, asset) in assets.iter().enumerate()` BORROWS each
-    // asset: `assets` keeps owning the Vec for the whole loop, and each
-    // iteration hands `&asset.name`, `asset.ecosystem` (Copy) and
-    // `&asset` onward without cloning anything.
-    for (index, asset) in assets.iter().enumerate() {
+    let mut need_delay = false;
+    for asset in &assets {
+        let current = match db::get_asset(pool, asset.id).await {
+            Ok(current) => current,
+            Err(AppError::NotFound(_)) => continue,
+            Err(e) => {
+                tracing::error!(error = %e, asset_id = asset.id, "re-reading asset mid-sync failed");
+                report.assets_failed += 1;
+                report.errors.push(format!(
+                    "asset {} ({} {} {}): reading current asset failed, matches left untouched",
+                    asset.id,
+                    asset.name,
+                    asset.ecosystem.as_str(),
+                    asset.version
+                ));
+                continue;
+            }
+        };
         // Polite pause BETWEEN queries only: sleeping before the first
         // asset would just delay the sync, and after the last wastes
         // 200ms before the report returns.
-        if index > 0 {
+        if need_delay {
             tokio::time::sleep(SYNC_DELAY).await;
         }
+        need_delay = true;
 
-        // The network call is ALL that happens inline here: its
-        // Result (success OR failure) is handed to
-        // `record_scan_outcome`, which owns every consequence.
-        // `&mut report` is reborrowed for this one call and released
-        // when it returns, so the next asset can take it again.
-        let outcome =
-            osv::query_osv_counted(client, &asset.name, asset.ecosystem, &asset.version).await;
-        record_scan_outcome(pool, asset, outcome, &mut report).await;
+        let outcome = osv::query_osv_counted(
+            client,
+            &current.name,
+            current.ecosystem,
+            &current.version,
+        )
+        .await;
+        record_scan_outcome(pool, &current, outcome, &mut report).await;
     }
```
```diff
--- a/core/src/matcher.rs
+++ b/core/src/matcher.rs
@@ -751,12 +751,14 @@
         }
     };
 
-    report.skipped_records += query.skipped_records;
-    match apply_scan_results(pool, asset, &query.vulnerabilities).await {
-        Ok(outcome) => {
+    match apply_scan_results_checked(pool, asset, &query.vulnerabilities).await {
+        Ok(ApplyStatus::Applied(outcome)) => {
+            report.skipped_records += query.skipped_records;
             report.assets_ok += 1;
             report.new_matches += outcome.new_matches;
             report.newly_fixed += outcome.newly_fixed;
         }
+        Ok(ApplyStatus::Skipped) => {}
         Err(e) => {
```
- **Regression Tests to Add (`core/src/matcher.rs`):**
  1. Extend `apply_for_deleted_asset_is_a_clean_noop` (or add a sibling test) calling `record_scan_outcome` for a deleted asset with `skipped_records: 2` and asserting `report.assets_ok == 0`, `report.assets_failed == 0`, and `report.skipped_records == 0`.
  2. Add `apply_skips_stale_snapshot_after_coordinate_or_version_edit`: create asset (`lodash 4.17.20`), call `db::update_asset` to change to `axios 1.7.0` (or `4.17.21`), call `apply_scan_results_checked(&pool, &stale_asset, &[v])`, and assert `Ok(ApplyStatus::Skipped)` and `matches_of(&pool, asset.id).is_empty()`. Also assert a `notes`-only update **does** still apply (`ApplyStatus::Applied`).

---

### [R-04] Redundant Allocation & `O(|vulns|)` Scan in `merged_cvss` (`core/src/matcher.rs:L451-L466`) — Resolved in `2cfaa8d`

- **Root Cause:**
  `merged_cvss` collects `Vec<&str>` of member IDs, sorts strings, then iterates sorted IDs calling `vulns.iter().find(|v| v.id == *id)`. That adds a heap allocation per duplicate group, scans all of `vulns` up to `|group|` times, and would only ever inspect the first matching `v.id` if `vulns` contained duplicate IDs.
- **Exact Change (`core/src/matcher.rs`):**
```diff
--- a/core/src/matcher.rs
+++ b/core/src/matcher.rs
@@ -449,21 +449,17 @@
         // CVSS fallback: smallest-id member carrying a vector wins,
         // and only fills a representative that has none (SQL guard).
-        let merged_cvss: Option<String> = {
-            let mut member_ids: Vec<&str> = group
-                .member_indices
-                .iter()
-                .map(|&i| vulns[i].id.as_str())
-                .collect();
-            member_ids.sort_unstable();
-            member_ids.iter().find_map(|id| {
-                vulns
-                    .iter()
-                    .find(|v| v.id == *id)
-                    .and_then(|v| v.cvss_vector.as_deref())
-                    .filter(|s| !s.is_empty())
-            })
-        }
-        .map(str::to_string);
+        let merged_cvss: Option<String> = group
+            .member_indices
+            .iter()
+            .filter_map(|&idx| {
+                let v = &vulns[idx];
+                v.cvss_vector
+                    .as_deref()
+                    .filter(|s| !s.is_empty())
+                    .map(|s| (v.id.as_str(), idx, s))
+            })
+            .min_by_key(|&(id, idx, _)| (id, idx))
+            .map(|(_, _, s)| s.to_string());
```
- **Verification:** Covered by existing `merged_aliases_and_cvss_land_on_representative` and `merged_facts_are_stored_on_the_match_for_display`.

---

### [R-05] `run.sh` Hardcodes `127.0.0.1` Instead of `BIND_ADDR` Host & `stop.sh` Comment Stripping — Resolved in `2cfaa8d`

- **Root Cause (`run.sh:L128-L151, L192, L197, L237, L276, L285`; `stop.sh:L67`):**
  1. `server/src/main.rs:L335` explicitly added `[::1]:<port>` support for IPv6 loopback binds (`BIND_ADDR=[::1]:3000`). However, `run.sh` extracts `port=${bind_addr##*:}` and hardcodes `127.0.0.1` everywhere (`api_url`, `VITE_API_TARGET`, `port_in_use` curl/`/dev/tcp` fallback, log output, and `start_frontend` error text at `L237`). It also accepts malformed `BIND_ADDR=3000` (missing `:`) because `${bind_addr##*:}` evaluates to `3000`.
  2. When connecting from local `curl`/Vite to wildcard `0.0.0.0` or `[::]`, the connect host must map to `127.0.0.1` or `[::1]`; meanwhile bash `/dev/tcp/<host>/<port>` requires unbracketed IPv6 (`::1`), whereas `curl` and URL targets require bracketed `[::1]`.
  3. `stop.sh:L67` strips quotes and `\r`, but unlike `run.sh:L119`, omits `s/[[:space:]]+#.*$//; s/^[[:space:]]+//; s/[[:space:]]+$//;` — so `BIND_ADDR=127.0.0.1:3005 # custom` silently falls back to reporting port `3000`.
- **Exact Changes (`run.sh` & `stop.sh`):**
```diff
--- a/run.sh
+++ b/run.sh
@@ -125,28 +125,39 @@
     info "No .env found; copied .env.example to .env"
   fi
 
-  local bind_addr
+  local bind_addr bind_host
   bind_addr=$(env_value BIND_ADDR)
   bind_addr=${bind_addr:-127.0.0.1:3000}
+  if [[ $bind_addr != *:* ]]; then
+    die "Could not parse HOST:PORT from BIND_ADDR='$bind_addr' in .env (expected HOST:PORT)"
+  fi
+  bind_host=${bind_addr%:*}
   port=${bind_addr##*:}
-  if [[ ! $port =~ ^[0-9]+$ ]] || (( port < 1 || port > 65535 )); then
-    die "Could not parse a port from BIND_ADDR='$bind_addr' in .env (expected HOST:PORT)"
+  if [[ -z $bind_host || ! $port =~ ^[0-9]+$ ]] || (( port < 1 || port > 65535 )); then
+    die "Could not parse HOST:PORT from BIND_ADDR='$bind_addr' in .env (expected HOST:PORT)"
   fi
-  api_url="http://127.0.0.1:$port/api/assets"
+  case $bind_host in
+    0.0.0.0) connect_host=127.0.0.1 ;;
+    '[::]'|'::') connect_host='[::1]' ;;
+    *) connect_host=$bind_host ;;
+  esac
+  api_url="http://$connect_host:$port/api/assets"
 
   # F-13: point the Vite /api proxy at the same host+port (vite.config.ts
   # reads VITE_API_TARGET), so a custom BIND_ADDR host/port works as-is.
-  export VITE_API_TARGET="http://127.0.0.1:$port"
+  export VITE_API_TARGET="http://$connect_host:$port"
 }
 
 port_in_use() {
   local p=$1
   if command -v ss >/dev/null 2>&1; then
     ss -ltn 2>/dev/null | awk -v port=":$p" 'NR > 1 && $4 ~ port "$" { found = 1 } END { exit !found }'
-  elif curl -s -o /dev/null --max-time 1 "http://127.0.0.1:$p/" 2>/dev/null; then
+  elif curl -s -o /dev/null --max-time 1 "http://${connect_host:-127.0.0.1}:$p/" 2>/dev/null; then
     return 0
   else
-    (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null
+    local tcp_host=${connect_host:-127.0.0.1}
+    tcp_host=${tcp_host#[}
+    tcp_host=${tcp_host%]}
+    (exec 3<>"/dev/tcp/$tcp_host/$p") 2>/dev/null
   fi
 }
```
```diff
--- a/run.sh
+++ b/run.sh
@@ -189,12 +189,12 @@
   if [[ $profile == release ]]; then
     info "Building backend (release). The first build can take a few minutes..."
     cargo build --release -p vulnwatch-server || die "Backend build failed."
-    info "Starting backend on http://127.0.0.1:$port ..."
+    info "Starting backend on http://$connect_host:$port ..."
     "$target_dir/release/vulnwatch-server" &
   else
     info "Building backend (debug)..."
     cargo build -p vulnwatch-server || die "Backend build failed."
-    info "Starting backend on http://127.0.0.1:$port ..."
+    info "Starting backend on http://$connect_host:$port ..."
     # Quieter default for dev, but never override an explicit RUST_LOG.
     RUST_LOG="${RUST_LOG:-info,vulnwatch_server=debug}" "$target_dir/debug/vulnwatch-server" &
   fi
```
```diff
--- a/run.sh
+++ b/run.sh
@@ -234,7 +234,7 @@
 
   code=$(curl -s -o /dev/null --max-time 5 -w '%{http_code}' "$url/api/assets" || true)
   [[ $code == 200 ]] ||
-    die "Frontend is up but its /api proxy returned '$code' (expected 200). Check that the backend runs on 127.0.0.1:3000 and matches the proxy in web/vite.config.ts."
+    die "Frontend is up but its /api proxy returned '$code' (expected 200). Check that the backend runs on $VITE_API_TARGET and matches the proxy in web/vite.config.ts."
 }
```
```diff
--- a/run.sh
+++ b/run.sh
@@ -273,16 +273,16 @@
     start_backend debug
     start_frontend "http://localhost:$frontend_port" "Vite dev server" ./node_modules/.bin/vite --strictPort
     open_browser "http://localhost:$frontend_port"
-    printf '\n%sVuln Watch (dev) -> http://localhost:%s   (API: http://127.0.0.1:%s)   Frontend hot-reloads; restart this script after Rust changes. Ctrl+C to stop.%s\n\n' \
-      "$C_OK" "$frontend_port" "$port" "$C_OFF"
+    printf '\n%sVuln Watch (dev) -> http://localhost:%s   (API: http://%s:%s)   Frontend hot-reloads; restart this script after Rust changes. Ctrl+C to stop.%s\n\n' \
+      "$C_OK" "$frontend_port" "$connect_host" "$port" "$C_OFF"
     wait_for_services "Frontend dev server"
   else
     start_backend release
     info "Building frontend (type-check + vite build)..."
     ( cd web && npm run build ) || die "Frontend build failed."
     start_frontend "http://localhost:$frontend_port" "frontend preview" ./node_modules/.bin/vite preview --strictPort
     open_browser "http://localhost:$frontend_port"
-    printf '\n%sVuln Watch is running -> http://localhost:%s   (API: http://127.0.0.1:%s)   Press Ctrl+C to stop.%s\n\n' \
-      "$C_OK" "$frontend_port" "$port" "$C_OFF"
+    printf '\n%sVuln Watch is running -> http://localhost:%s   (API: http://%s:%s)   Press Ctrl+C to stop.%s\n\n' \
+      "$C_OK" "$frontend_port" "$connect_host" "$port" "$C_OFF"
     wait_for_services "Frontend preview"
   fi
 }
```
```diff
--- a/stop.sh
+++ b/stop.sh
@@ -64,7 +64,7 @@
   # F-13: honor a custom BIND_ADDR port from .env when present.
   if [[ -f "$ROOT/.env" ]]; then
     local v
-    v=$(sed -n -E 's/^[[:space:]]*BIND_ADDR[[:space:]]*=[[:space:]]*//p' "$ROOT/.env" | tail -n 1 | tr -d '\r' | tr -d "\"'")
+    v=$(sed -n -E 's/^[[:space:]]*BIND_ADDR[[:space:]]*=[[:space:]]*//p' "$ROOT/.env" | tail -n 1 | tr -d '\r' | sed -E "s/[[:space:]]+#.*$//; s/^[[:space:]]+//; s/[[:space:]]+$//; s/^'(.*)'\$/\\1/; s/^\"(.*)\"\$/\\1/")
     if [[ $v =~ :([0-9]+)$ ]]; then
       backend_port=${BASH_REMATCH[1]}
     fi
```

---

### [R-06] Small Cleanup & Test Coverage Items (`core/`, `web/`, `server/`)

#### [R-06a] Deduplicate `cvss_vector` Preference Chain (`core/src/osv.rs:L285-L305`) — Resolved in `2cfaa8d`
- **Root Cause:** `record.severity.iter().filter(|s| !s.score.is_empty()).find(...)` is copy-pasted for `"CVSS_V3"`, `"CVSS_V4"`, `"CVSS_V2"`, and fallback.
- **Exact Change (`core/src/osv.rs`):**
```diff
--- a/core/src/osv.rs
+++ b/core/src/osv.rs
@@ -282,25 +282,14 @@
     // ... and the raw CVSS vector for display: prefer a non-empty
     // CVSS_V3, then CVSS_V4, then CVSS_V2, then any non-empty entry
     // (F-11: an empty CVSS_V3 entry must not shadow a usable vector).
-    let cvss_vector = record
-        .severity
-        .iter()
-        .filter(|s| !s.score.is_empty())
-        .find(|s| s.type_ == "CVSS_V3")
-        .or_else(|| {
-            record
-                .severity
-                .iter()
-                .filter(|s| !s.score.is_empty())
-                .find(|s| s.type_ == "CVSS_V4")
-        })
-        .or_else(|| {
-            record
-                .severity
-                .iter()
-                .filter(|s| !s.score.is_empty())
-                .find(|s| s.type_ == "CVSS_V2")
-        })
+    let cvss_vector = ["CVSS_V3", "CVSS_V4", "CVSS_V2"]
+        .iter()
+        .find_map(|&kind| {
+            record
+                .severity
+                .iter()
+                .find(|s| s.type_ == kind && !s.score.is_empty())
+        })
         .or_else(|| record.severity.iter().find(|s| !s.score.is_empty()))
         .map(|s| s.score.clone());
```

#### [R-06b] Invisible Hover Background on `ErrorBanner` Dismiss Button (`web/src/ui.tsx:L97, L105`) — Resolved in `2cfaa8d`
- **Root Cause:** The outer `ErrorBanner` container (`L97`) uses `bg-danger-bg`, and the **Dismiss** `<button>` (`L105`) sets `hover:bg-danger-bg` — producing zero visual background contrast on hover (unlike **Retry** at `L114`, which pairs `bg-surface` with `border-danger-border`).
- **Exact Change (`web/src/ui.tsx`):**
```diff
--- a/web/src/ui.tsx
+++ b/web/src/ui.tsx
@@ -102,7 +102,7 @@
           {onDismiss && (
             <button
               type="button"
-              className="rounded-md px-2 py-1 text-xs font-medium text-danger transition-colors hover:bg-danger-bg"
+              className="rounded-md border border-transparent px-2 py-1 text-xs font-medium text-danger transition-colors hover:border-danger-border hover:bg-surface"
               onClick={onDismiss}
             >
               Dismiss
```

#### [R-06c] Sync Test Attribute & DB Integration Coverage for Sticky Active Priority (`core/src/matcher.rs:L1562-L1586`) — Resolved in `2cfaa8d`
- **Root Cause:**
  1. `active_sticky_match_beats_fixed_sticky_match` is marked `#[tokio::test]` (`L1562`) on an `async fn` containing zero `.await` expressions.
  2. It only exercises `representative_id(...)` in memory rather than proving an end-to-end DB `apply_scan_results` merge keeps an `Acknowledged` `PYSEC-2026-222` match intact without reviving a `Fixed` `GHSA-aaaa` row.
- **Exact Change (`core/src/matcher.rs`):**
  1. Change `#[tokio::test]\n    async fn active_sticky_match_beats_fixed_sticky_match()` to `#[test]\n    fn active_sticky_match_beats_fixed_sticky_match()`.
  2. Add a DB-backed `#[tokio::test]` (`apply_scan_results_prefers_active_sticky_over_fixed_sticky`) using the existing `test_pool()`, `create()`, `vuln()`, `ack()`, `apply_scan_results()`, and `matches_of()` helpers in `matcher.rs`:
     - Seed `GHSA-aaaa` (`apply_scan_results`), then call `apply_scan_results(&pool, &asset, &[])` so `GHSA-aaaa` is `MatchStatus::Fixed`.
     - Seed `PYSEC-2026-222` and `ack` it (`MatchStatus::Acknowledged`).
     - Apply `[GHSA-aaaa, bridge-with-aliases([GHSA-aaaa, PYSEC-2026-222]), PYSEC-2026-222]`.
     - Assert `PYSEC-2026-222` stays `MatchStatus::Acknowledged` and `GHSA-aaaa` stays `MatchStatus::Fixed` (not revived).

#### [R-06d / F-14] Remaining Open Test Coverage Gaps (`web/`, `kev.rs`, `server/src/main.rs`) — Resolved (`2cfaa8d` backend tests + post-`2cfaa8d` Vitest suite)
1. **Frontend tests (`web/package.json`):** No test runner or component tests exist yet. Consider adding `vitest` + `@testing-library/react` to verify:
   - Tab switch during pending sync preserves `Sync now` disabled state and displays `SyncReportSummary` on return (`App.tsx`).
   - Deleting an edited asset mid-edit resets `editingId` cleanly (`Watchlist.tsx`).
   - `ErrorBanner` Dismiss button clears `deleteError`.
   - `AssetDetail` does not query matches after `GET /api/assets/{id}` returns `404`.
2. **Streamed cap test (`core/src/kev.rs:L78-L92`):** `parse_kev` has unit tests, but `kev::read_body_capped` itself has no automated test against a local mock TCP/HTTP chunked stream proving an over-limit response aborts mid-stream cleanly with `AppError::Network`.
3. **Request timeout integration test (`server/src/main.rs`):** Add a test exercising the `30 s` `TimeoutLayer` (with a parameterized timeout helper in `build_router_with_timeout`) confirming a stalled non-sync handler returns HTTP `408` wrapped as `{"error": ...}` JSON via `jsonify_error_responses`.

---

## 7. Recommended Execution Sequence & Verification Plan

### Execution Sequence
1. **`R-01` (`server/src/main.rs`):** Replace `.expect(...)` in `shutdown_signal()` with non-panicking `match` + `tracing::warn!` + `std::future::pending()`.
2. **`R-02` (`core/src/db.rs`):** Wrap `list_matches`'s two queries in a `DEFERRED` transaction (`&mut *tx`).
3. **`R-03` & `R-04` & `R-06a` & `R-06c` (`core/src/matcher.rs`, `core/src/osv.rs`):** Guard mid-sync deletes/edits in `sync_all` + `apply_scan_results_checked` + `record_scan_outcome`, optimize `merged_cvss` to single-pass `min_by_key`, deduplicate `osv.rs` `cvss_vector`, convert `active_sticky_match_beats_fixed_sticky_match` to `#[test]`, and add the DB-backed `apply_scan_results_prefers_active_sticky_over_fixed_sticky` + mid-sync edit/delete tests.
4. **`R-06b` & `R-05` (`web/src/ui.tsx`, `run.sh`, `stop.sh`):** Fix `ErrorBanner` Dismiss button hover contrast, parse host+port cleanly from `BIND_ADDR` (supporting `[::1]`, `0.0.0.0`, `[::]`), and match `run.sh` inline `# comment` stripping in `stop.sh`.
5. **`F-14` (optional / hardening):** Add streaming cap test (`kev.rs`), 408 timeout router test (`server/src/main.rs`), and Vitest component suite (`web/`).

### Automated Verification Commands
Run from workspace root after applying fixes:
```sh
rg -n "\.(unwrap|expect)\(|panic!|unsafe" core/src server/src
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --workspace
cargo audit
npm --prefix web run typecheck
npm --prefix web test
npm --prefix web audit
npm --prefix web run build
```

### Manual End-to-End Checks
1. **`BIND_ADDR=[::1]:3000` with `./run.sh dev`:** Verify backend binds `[::1]:3000`, `run.sh` polls `http://[::1]:3000/api/assets`, Vite proxies `/api` to `http://[::1]:3000` cleanly, and `./stop.sh` cleans up and checks custom port `3000` (and custom port e.g. `3005` with inline `.env` `# comment`).
2. **Graceful shutdown (`SIGTERM`):** Trigger `./stop.sh` during/after requests and verify clean `shutdown signal (SIGTERM) received` log and zero killed-mid-write SQLite errors.
3. **Mid-sync asset edit/delete:** Start `Sync now` on a multi-asset watchlist, immediately `PUT` or `DELETE` a queued asset, and confirm no stale CVEs attach and deleted assets do not increment `assets_ok` or `assets_failed`.
4. **UI contrast check:** Trigger an error with a dismissable `ErrorBanner` and hover over **Dismiss** to verify visible surface/border hover state.
