# Vuln Watch — Comprehensive Project Audit & Remediation Guide

- **Audited Commit:** `7fd1717` (`main`, clean working tree at audit start)
- **Audit Scope:** Every source, migration, configuration, build, and script file across `Cargo.toml`, `rust-toolchain.toml`, `.env.example`, `.gitignore`, `README.md`, `migrations/*.sql`, `core/`, `server/`, `web/`, `run.sh`, `stop.sh`, and reconciliation against the prior `docs/REVIEW.md`.
- **Execution Policy:** Read-only code audit + non-modifying local checks (`cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked --workspace`, `cargo audit --no-fetch`, `npm --prefix web run typecheck`, `npm --prefix web audit`). No source files other than this `docs/audit.md` were created or modified.

---

## 1. Executive Summary & Live Baseline Status

Vuln Watch is a disciplined, security-conscious personal CVE/KEV tracker split into three cleanly bounded layers:
1. **`core/` (`vulnwatch-core`)** — HTTP-agnostic domain models, input validation, SQLite persistence/migrations, CISA KEV + OSV.dev clients, priority rules, deterministic duplicate merging, and sync orchestration.
2. **`server/` (`vulnwatch-server`)** — Thin Axum 0.8 JSON API enforcing localhost-only browser-attack protections (`Host` allow-list, JSON `Content-Type` gate, no CORS, 16 KiB body limit, 30 s request timeout on non-sync routes, sanitized error envelope).
3. **`web/` (`vulnwatch-web`)** — React 19 + TypeScript + TanStack Query v5 + Tailwind CSS v4 + Vite 8 SPA served same-origin with `/api` proxied to `127.0.0.1:3000`.

```mermaid
flowchart LR
    UI["web/ (React 19 + Vite :5173/:4173)"] -->|"Same-origin /api (proxy changeOrigin: true)"| API["server/ (Axum 127.0.0.1:3000)"]
    API -->|"Host allow-list, 16KiB cap, JSON CT, 30s timeout (except /api/sync)"| CORE["core/ (vulnwatch-core)"]
    CORE -->|"sqlx 0.9 (WAL, foreign_keys=ON, 5s busy_timeout)"| DB[("SQLite (vulnwatch.db)")]
    CORE -->|"HTTPS-only, rustls, 10s/30s timeouts, 16MiB stream cap"| KEV["CISA KEV JSON"]
    CORE -->|"HTTPS-only, rustls, 32MiB/page, 64MiB total, 10 pages max"| OSV["OSV.dev POST /v1/query"]
```

### Verified Command Results (Run on `7fd1717`)

| Check | Outcome | Observed Details |
| --- | --- | --- |
| `cargo fmt --check` | **FAIL (exit 1)** | Formatting drift in `core/src/db.rs` at lines `1218`, `1258`, and `1276` (test blocks). |
| `cargo clippy --locked --all-targets -- -D warnings` | **PASS (exit 0)** | Clean across workspace, zero warnings. |
| `cargo test --locked --workspace` | **PASS (exit 0)** | `vulnwatch-core`: `72 passed; 0 failed; 3 ignored` (live network tests); `vulnwatch-server`: `16 passed; 0 failed; 0 ignored`; doc-tests: `0`. |
| `cargo audit --no-fetch` | **PASS (exit 0)** | Scanned 251 dependencies against 1,629 cached advisories: **0 vulnerabilities**, 1 allowed warning (`RUSTSEC-2026-0543`: `chrono 0.4.45` unmaintained, no fixed upgrade; also required transitively by `sqlx`). |
| `npm --prefix web run typecheck` (`tsc --noEmit`) | **PASS (exit 0)** | Clean TypeScript 7.0.2 strict type-check. |
| `npm --prefix web audit` | **PASS (exit 0)** | Reported `found 0 vulnerabilities` (ran inside sandbox; re-run with full network access in CI/local shell to verify live registry advisories). |

**Bottom line:** No Critical or High security vulnerabilities were found. However, the audit identified **1 formatting check failure**, **7 correctness/UX/concurrency bugs**, **1 memory-amplification hardening issue**, **4 small complexity/duplication cleanups**, and **3 operational/script rough edges**.

---

## 2. Prior Review Reconciliation (`docs/REVIEW.md`)

`docs/REVIEW.md` (dated `2026-12-09`) recorded 24 items (`VW-01`–`VW-24`) before git initialization. Cross-checking against current `HEAD` (`7fd1717`):
- **`VW-01`–`VW-07`, `VW-09`–`VW-18`, `VW-20`, `VW-22`–`VW-24`:** Verified fixed in current code and covered by `core` (`72` unit tests) and `server` (`16` integration tests). Specifically, `web/dist/index.html` now places the `<meta http-equiv="Content-Security-Policy">` immediately after `<head>`, `vite.config.ts` explicitly sets `changeOrigin: true`, `server` scrubs all extractor rejections via `jsonify_error_responses`, `db::update_match_status` enforces `status != 'fixed'` atomically in SQL, and `matcher` implements sticky representatives.
- **`VW-19` (previously `deferred`):** Partially implemented since `docs/REVIEW.md`—`web/src/Dashboard.tsx` now uses `placeholderData: keepPreviousData` (`L191`) and threads `AbortSignal` through `web/src/api.ts`. **Remaining gap:** no frontend test runner/component tests exist (`web/package.json` only has `dev`, `build`, `preview`, `typecheck`), and `QueryClient` still uses default `retry: 3`.
- **`VW-08` (previously `skipped`):** Per-response byte caps exist (`16 MiB` KEV, `32 MiB`/page and `64 MiB` total OSV), but JSON is still double-parsed through `serde_json::Value` DOM trees (`F-03` below) and record/field lengths (other than `summary` at 500 chars) remain unbounded.
- **`VW-21` (previously `skipped`):** `db::update_asset` still updates coordinates without clearing or flagging stale matches (`F-02` below).

---

## 3. Security Posture & Trust Boundary Verification

| Trust Boundary | Mechanism & Source Location | Audit Result |
| --- | --- | --- |
| **DB / SQL queries** | Static SQL strings with `?` binds in `core/src/db.rs` and `core/src/matcher.rs`; `PRAGMA foreign_keys = ON` per connection (`db.rs:L132`). | **Sound.** `list_matches` binds `Option` filters into constant SQL predicates (`L625-L627`). `delete_orphan_vulnerabilities` (`L737-L740`) uses `NOT IN (SELECT vuln_id FROM matches)` where `matches.vuln_id` is `NOT NULL`, avoiding the SQL `NULL` trap. |
| **HTTP -> Server boundary** | `require_local_host` (`server/src/main.rs:L231-L248`), `require_json_content_type` (`L257-L282`), `DefaultBodyLimit::max(16 * 1024)` (`L386`), `TimeoutLayer` 30 s (`L368-L371`, excluded on `/api/sync`), no CORS layer. | **Sound for `127.0.0.1`/IPv4.** Cross-origin `POST` simple requests fail `require_json_content_type` (`415`), `PUT`/`PATCH`/`DELETE`/`application/json` require a CORS preflight that fails without CORS headers (`405`), and DNS rebinding fails `Host` (`403`). **Gaps:** omits `[::1]:<port>` and `:0` ephemeral port (`F-07`). |
| **Error sanitization** | `ApiError::into_response` (`server/src/main.rs:L170-L190`), `jsonify_error_responses` (`L295-L330`), `record_scan_outcome` (`core/src/matcher.rs:L646-L689`). | **Sound.** Client responses contain only `{"error":"..."}` with generic messages; raw `sqlx`/`reqwest` causes stay in `tracing::error!`. Note `NewAsset::validate` echoes bounded user-supplied `name`/`version` strings in `Validation` errors (safe: JSON-escaped and rendered as React text nodes). |
| **Server -> External feeds** | `kev::http_client` (`core/src/kev.rs:L63-L73`), `read_body_capped` (`L78-L92`), `osv::advance_pagination` (`core/src/osv.rs:L374-L386`), fixed HTTPS URLs (`kev.rs:L25`, `osv.rs:L31`). | **Sound.** `.https_only(true)` prevents `https -> http` redirect downgrades; no compression features enabled in `reqwest`, so streamed byte caps defeat compressed/chunked payload bombs; truncated pagination aborts with `Err` so matches are never falsely marked `Fixed`. **Gap:** double JSON parsing via `serde_json::Value` (`F-03`). |
| **Browser / UI rendering** | Pure React JSX nodes; `SummaryText` (`web/src/ui.tsx:L136-L156`); `VulnerabilityId` regex guard (`web/src/MatchTable.tsx:L77-L132`); `cspMetaPlugin` (`web/vite.config.ts:L26-L44`). | **Sound.** Zero `dangerouslySetInnerHTML`. Links only emit for strict `CVE-*` / `GHSA-*` patterns to `https://www.cve.org` / `https://github.com/advisories/` with `encodeURIComponent` and `rel="noopener noreferrer"`. Production `web/dist/index.html` places CSP `<meta>` before `<script>`/`<link>`. Note: `<meta>` CSP cannot enforce `frame-ancestors`; a real reverse proxy serving `dist/` must set `X-Frame-Options` / `frame-ancestors` and `X-Content-Type-Options: nosniff` headers. |
| **Secrets & Local State** | `.gitignore` ignores `.env`, `.env.*` (`!.env.example`), `*.db*`, `*.sqlite3*`, `/target`, `node_modules/`, `web/dist/`. | **Sound.** `.env` and `vulnwatch.db*` exist locally and are untracked (`git status -s` clean). `Cargo.lock` and `web/package-lock.json` are tracked. |

---

## 4. Prioritized Findings Ledger

| ID | Severity | Area | Location | Summary |
| --- | --- | --- | --- | --- |
| **F-01** | **Medium** | Core / Validation | `core/src/models.rs:L196-L211` | `NewAsset::validate` validates **untrimmed** `version` (rejects `" 1.0.0 "`), inconsistent with `name` (`L177`) and `db.rs` (`L191`, `L238`). |
| **F-02** | **Medium** | Core / Data Integrity | `core/src/db.rs:L228-L247` | `update_asset` leaves stale `matches` attached after package coordinates change until the next sync. |
| **F-03** | **Medium** | Core / Memory & DoS | `core/src/kev.rs:L117-L127`, `core/src/osv.rs:L223-L231` | `parse_kev` and `parse_osv_response` build a full `serde_json::Value` DOM tree (up to 32 MiB/page JSON) only to check `.is_object()`. |
| **F-04** | **Medium** | Frontend / State | `web/src/App.tsx:L81-L97`, `web/src/Dashboard.tsx:L160-L223` | Tab switching unmounts `DashboardView`, losing active sync spinner, `lastReport`, errors, and filters. |
| **F-05** | **Low-Med** | Core / Concurrency | `core/src/matcher.rs:L585-L689` | Deleting an asset mid-sync causes FK failure in `apply_scan_results`, falsely incrementing `assets_failed` in `SyncReport`. |
| **F-06** | **Low-Med** | Core / Deduplication | `core/src/matcher.rs:L235-L254`, `L351-L358` | Sticky lookup includes `fixed` rows; merging a resurrected `fixed` row with an active `acknowledged`/`ignored` row can override the active row. |
| **F-07** | **Low-Med** | Server / Networking | `server/src/main.rs:L339-L343`, `L622-L629` | `AllowedHosts` omits `[::1]:<port>` and uses `config.bind_addr` instead of `listener.local_addr()` (breaks `:0` ephemeral bind). |
| **F-08** | **Low** | Core / Performance | `core/src/db.rs:L647-L675` | `list_matches` runs an N+1 query (`SELECT alias ...` per distinct `vuln_id`), contradicting `core/src/models.rs:L291-L295`. |
| **F-09** | **Low** | Frontend / UX & Cache | `web/src/main.tsx:L29`, `web/src/AssetDetail.tsx:L33-L36`, `web/src/Watchlist.tsx:L48-L408` | Default 3x retries on 4xx errors; `AssetDetail` fetches matches for missing assets; `Watchlist` has undismissable `deleteError`, stale `editingId`, and mobile parity gaps. |
| **F-10** | **Low** | Server / API Errors | `server/src/main.rs:L455` | `status_filter` error message omits `all` even though `L450` accepts `?status=all`. |
| **F-11** | **Low** | Core / Display & Hygiene | `core/src/db.rs:L1218-L1285`, `core/src/matcher.rs`, `core/src/osv.rs` | `cargo fmt --check` currently fails on `core/src/db.rs`; merged sibling aliases/CVSS hidden in `MatchDetail`; SQLite case-sensitive asset `UNIQUE` vs OSV normalization; `cvss_vector` empty fallback order. |
| **F-12** | **Info** | Cleanup / A11y / Ops | `server/src/main.rs`, `web/src/MatchTable.tsx`, `core/Cargo.toml`, `server/Cargo.toml` | Duplicated JSON CT check, discarded `to_bytes` buffer, `Vec` alloc per CVE check, missing graceful shutdown, `tabIndex={0}` on static `<span>`s, dead `thead` sticky CSS, tokio test features in `[dependencies]`. |
| **F-13** | **Info** | Tooling / Scripts | `web/vite.config.ts:L56-L58`, `run.sh`, `stop.sh` | Vite proxy port hardcoded to `3000`; `env_value()` ignores single quotes/`export `; `curl` lacks `--max-time`; `stop.sh` hardcodes checked ports. |
| **F-14** | **Info** | Testing Coverage | `web/package.json`, `core/`, `server/` | No frontend test runner; no unit test for `kev::read_body_capped` against a mock HTTP stream or `server` 408 timeout layer. |

---

## 5. Detailed Findings & File-by-File Remediation Instructions

### 5.1 Core Library (`core/`)

#### [F-01] `NewAsset::validate` validates untrimmed `version` (`core/src/models.rs:L174-L231`)
- **Root cause:** `NewAsset::validate` binds `let name = self.name.trim();` (`L177`) and validates `name` (`L178-L190`). For `version`, it checks `self.version.trim().is_empty()` (`L196`), then validates `&self.version` directly (`L201`, `L206`). Both `db::create_asset` (`core/src/db.rs:L191`) and `db::update_asset` (`core/src/db.rs:L238`) bind `input.version.trim()`.
- **Edge cases noted in `models.rs`:**
  - `only_allowed` (`L236-L238`) uses `char::is_alphanumeric()` (Unicode) rather than `is_ascii_alphanumeric()`. This is safe (bound SQL + JSON payload), though non-ASCII lookalikes pass.
  - `notes` (`L220-L224`) checks `c.is_control() && c != '\n' && c != '\t'`, rejecting `\r` (CRLF) from non-browser API clients. Decide if `\r` should also be permitted or normalized.
- **Exact change (`core/src/models.rs`):**
```diff
--- a/core/src/models.rs
+++ b/core/src/models.rs
@@ -193,19 +193,20 @@ impl NewAsset {
         // ". - _ + !" (the "!" allows PEP 440 epochs like "2!1.0").
         // Spaces and ">=" constraints are rejected on purpose: OSV does
         // the real version matching, we just need one concrete version.
-        if self.version.trim().is_empty() {
+        let version = self.version.trim();
+        if version.is_empty() {
             return Err(AppError::Validation(
                 "version must not be empty".to_string(),
             ));
         }
-        if self.version.chars().count() > MAX_VERSION_LEN {
+        if version.chars().count() > MAX_VERSION_LEN {
             return Err(AppError::Validation(format!(
                 "version is longer than {MAX_VERSION_LEN} characters"
             )));
         }
-        if !only_allowed(&self.version, ".-_+!") {
+        if !only_allowed(version, ".-_+!") {
             return Err(AppError::Validation(format!(
-                "version '{}' contains invalid characters",
-                self.version
+                "version '{version}' contains invalid characters"
             )));
         }
```
- **Regression test to add:** Extend `core/src/models.rs` (`valid_new_assets_pass_validation`) and `core/src/db.rs` (`trimmed_values_are_stored`) to test `"  1.0.0  "` stores as `"1.0.0"`.

---

#### [F-02] Stale matches survive `db::update_asset` (`core/src/db.rs:L228-L247`)
- **Root cause:** `update_asset` updates `assets` in place without checking whether `name`, `ecosystem`, or `version` changed.
- **Impact:** Changing an asset from `lodash 4.17.20` to `axios 1.7.0` leaves `lodash` matches visible under `axios` on both Dashboard and Asset Detail until the next `Sync now`, and the next sync marks those `lodash` CVEs as `Fixed` under `axios`.
- **Instruction (`core/src/db.rs`):**
  1. Open a transaction (`let mut tx = pool.begin().await.map_err(...)?;`).
  2. Read current `(name, ecosystem, version)` for `id` (return `AppError::NotFound` if missing).
  3. Execute `UPDATE assets SET name = ?, ecosystem = ?, version = ?, notes = ? WHERE id = ? RETURNING ...`.
  4. Compare `(prior_name, prior_ecosystem)` against `(input.name.trim(), input.ecosystem.as_str())` (and decide per product preference whether `version` bumps also clear matches, or retain them so the next sync counts upgraded CVEs as `newly_fixed`).
  5. When clearing, run `DELETE FROM matches WHERE asset_id = ?` on `&mut *tx`, then `tx.commit()`.
  6. Add unit tests in `core/src/db.rs`: editing `notes` preserves matches; changing `name` or `ecosystem` deletes stale matches.

---

#### [F-03] Memory-amplification double parse in KEV & OSV parsers (`core/src/kev.rs:L114-L187`, `core/src/osv.rs:L215-L249`)
- **Root cause:** Both `kev::parse_kev` (`kev.rs:L117-L127`) and `osv::parse_osv_response` (`osv.rs:L223-L231`) call `serde_json::from_slice::<serde_json::Value>(bytes)` first solely to check `value.is_object()` (because derived `Deserialize` on structs accepts JSON arrays `[]`), then call `serde_json::from_value`.
- **Impact:** Builds a massive intermediate `Value` tree (allocating maps, vectors, and strings for every ignored field in up to 16 MiB KEV or 32 MiB/page OSV payloads).
- **Related improvements:**
  - `kev.rs:L176`: `let parts: Vec<&str> = id.split('-').collect();` allocates a `Vec` for every KEV entry (~1,800+ entries). Replace with iterator `.next()` tuple matching.
  - `kev.rs:L84` (`read_body_capped`): change `if body.len() + chunk.len() > max_bytes` to `if chunk.len() > max_bytes - body.len()` to avoid any theoretical `usize` wrap on 32-bit platforms.
  - `osv.rs:L355` (`add_page_bytes`): use `checked_add` (`*total = total.checked_add(page_bytes).unwrap_or(usize::MAX);`).
- **Exact change (`core/src/kev.rs` & `core/src/osv.rs`):**
```diff
--- a/core/src/kev.rs
+++ b/core/src/kev.rs
@@ -81,7 +81,7 @@ pub(crate) async fn read_body_capped(
 ) -> Result<Vec<u8>, AppError> {
     let mut body: Vec<u8> = Vec::new();
     while let Some(chunk) = response.chunk().await.map_err(network_err)? {
-        if body.len() + chunk.len() > max_bytes {
+        if chunk.len() > max_bytes - body.len() {
             return Err(AppError::Network(format!(
                 "response exceeded size limit of {max_bytes} bytes"
             )));
@@ -114,17 +114,15 @@ async fn fetch_url(client: &reqwest::Client, url: &str) -> Result<Vec<u8>, AppEr
 pub fn parse_kev(bytes: &[u8]) -> Result<KevCatalog, AppError> {
-    // Bad JSON is a Parse error at this boundary — callers never see
-    // serde_json's error type, and nothing here can panic on bad input.
-    let value: serde_json::Value = serde_json::from_slice(bytes)
-        .map_err(|e| AppError::Parse(format!("KEV feed JSON: {e}")))?;
     // Serde structs also accept JSON arrays (fields in order); the real
-    // feed is always an object, so require one explicitly.
-    if !value.is_object() {
+    // feed is always an object, so require '{' directly without building a Value DOM.
+    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
         return Err(AppError::Parse(
             "KEV feed JSON root is not an object".to_string(),
         ));
     }
-    let feed: KevFeedRaw = serde_json::from_value(value)
+    let feed: KevFeedRaw = serde_json::from_slice(bytes)
         .map_err(|e| AppError::Parse(format!("KEV feed JSON: {e}")))?;
@@ -173,13 +171,10 @@ struct KevEntryRaw {
 fn is_valid_cve_id(id: &str) -> bool {
-    // Split into exactly 3 dash-separated parts and check each shape.
-    // `collect` turns the split iterator into a Vec we can index/count.
-    let parts: Vec<&str> = id.split('-').collect();
-    if parts.len() != 3 {
-        return false;
-    }
-    let (prefix, year, sequence) = (parts[0], parts[1], parts[2]);
-
-    prefix == "CVE"
+    let mut parts = id.split('-');
+    let (Some("CVE"), Some(year), Some(sequence), None) =
+        (parts.next(), parts.next(), parts.next(), parts.next())
+    else {
+        return false;
+    };
+    year.len() == 4
         && year.bytes().all(|b| b.is_ascii_digit())
         && sequence.len() >= 4
         && sequence.bytes().all(|b| b.is_ascii_digit())
 }
```
*(Apply the same single-pass `b'{'` check + `serde_json::from_slice` replacement in `core/src/osv.rs:L223-L231`.)*

---

#### [F-05] Mid-sync asset deletion race (`core/src/matcher.rs:L585-L689`)
- **Root cause:** `sync_all` snapshots `assets` via `db::list_assets(pool).await` (`L585`), then loops with `SYNC_DELAY` (`200ms`). If an asset is deleted via `DELETE /api/assets/{id}` before `sync_all` reaches it, `apply_scan_results` inserts into `matches` for a missing `asset_id`, triggering SQLite `FOREIGN KEY constraint failed` and causing `record_scan_outcome` (`L677-L686`) to increment `report.assets_failed` and push an error string.
- **Instruction (`core/src/matcher.rs`):**
  1. Inside `apply_scan_results`'s transaction (`L344`), check `let exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM assets WHERE id = ?").bind(asset.id).fetch_optional(&mut *tx).await.map_err(db_err)?;`. If `None`, return `Ok(ApplyOutcome::default())` cleanly (or introduce an explicit `ApplyOutcome` / skip check in `sync_all` before querying OSV).
  2. Add a regression test in `core/src/matcher.rs` deleting an asset and confirming `apply_scan_results` does not error.

---

#### [F-06] Sticky representative treats `fixed` matches equally with active rows (`core/src/matcher.rs:L235-L254`, `L351-L358`)
- **Root cause:** `existing_match_vuln_ids` queries `SELECT vuln_id FROM matches WHERE asset_id = ?` without distinguishing `status = 'fixed'` from `new`/`acknowledged`/`ignored`.
- **Impact:** If `GHSA-aaaa` was previously `fixed`, and `PYSEC-2026-222` is currently `acknowledged`, and a later sync returns a bridge record linking both, `representative_id` picks `"GHSA-aaaa"` (smaller ID), revives the `fixed` row to `new`, and sweeps the `acknowledged` `PYSEC-2026-222` row to `fixed`.
- **Instruction (`core/src/matcher.rs`):**
  1. Query `(vuln_id, status)` in `apply_scan_results` (`L351-L358`), separating `active_match_vuln_ids` (`status != 'fixed'`) from `all_existing_match_vuln_ids`.
  2. In `representative_id`, prefer `.filter(|id| active_match_vuln_ids.contains(*id)).min()`, then `.or_else(|| ... all_existing_match_vuln_ids ...)`, then `.or_else(|| ... all members ...)`.
  3. Add a unit test next to `sticky_representative_picks_smallest_of_two_existing_matches` verifying an active `acknowledged` sticky match beats a `fixed` sticky match.

---

#### [F-08] N+1 query in `db::list_matches` (`core/src/db.rs:L647-L675`)
- **Root cause:** `models.rs:L291-L295` states `db::list_matches` avoids N+1 queries, yet `db.rs:L658-L664` executes `SELECT alias FROM vuln_aliases WHERE vuln_id = ? ORDER BY alias` inside the row loop for every distinct `vuln_id`.
- **Instruction (`core/src/db.rs`):**
  - When `!rows.is_empty()`, execute one query using the exact same filter bindings:
    ```sql
    SELECT va.vuln_id, va.alias
    FROM vuln_aliases va
    WHERE va.vuln_id IN (
        SELECT DISTINCT m.vuln_id
        FROM matches m
        WHERE (? IS NULL OR m.asset_id = ?)
          AND (? IS NULL OR m.status = ?)
          AND (? = 0 OR m.status NOT IN ('fixed', 'ignored'))
    )
    ORDER BY va.vuln_id, va.alias
    ```
  - Accumulate into `HashMap<String, Vec<String>>` and consume directly when constructing `MatchDetail` rows.

---

#### [F-11] Formatting failure, display/matching nuances, and dependency hygiene (`core/`)
1. **Formatting failure (`core/src/db.rs:L1218, L1258, L1276`):** Run `cargo fmt` (or fix the 3 multi-line `.await.expect(...)` chains in tests) so `cargo fmt --check` passes.
2. **Typed SQLite unique-violation check (`core/src/db.rs:L168-L175`):** Replace `msg.contains("UNIQUE constraint failed")` in `map_write_err` with `e.as_database_error().is_some_and(|d| d.is_unique_violation())`.
3. **Merged duplicate `aliases`/`cvss_vector` visibility (`core/src/matcher.rs` + `core/src/db.rs`):** `MatchDetail.vulnerability.aliases` and `cvss_vector` only reflect the representative record, so a match promoted to `Critical` via a sibling record's KEV CVE alias (`in_kev = 1` stored on `matches`) may not list that CVE alias in the expanded UI. Consider whether to also store/fetch merged aliases across the group.
4. **Empty `CVSS_V3` fallback (`core/src/osv.rs:L285-L291`):** Filter `!s.score.is_empty()` *before* `.find(|s| s.type_ == "CVSS_V3")` so an empty `CVSS_V3` entry still falls back to another valid severity vector (and optionally prefer `CVSS_V4` over legacy `CVSS_V2` if `CVSS_V3` is absent).
5. **Manifest hygiene (`core/Cargo.toml:L24`, `server/Cargo.toml:L27-L28`):** Move `tokio` `"macros"` and `"rt-multi-thread"` in `core/Cargo.toml` to `[dev-dependencies]` (library code only uses `"time"`). In `server/Cargo.toml`, `reqwest` (`"json"`) and `sqlx` (`"chrono"`) only exist to spell `AppState` field types (`core` can re-export `pub use reqwest::Client;` / `pub use sqlx::SqlitePool;` or `server` can drop unneeded feature flags).

---

### 5.2 HTTP Server (`server/src/main.rs`)

#### [F-07] `Host` allow-list omits `[::1]` and ephemeral `:0` bind port (`L339-L343`, `L622-L629`)
- **Root cause:**
  - `AllowedHosts` only inserts `127.0.0.1:<port>` and `localhost:<port>`.
  - `main` passes `config.bind_addr` instead of `listener.local_addr()`.
- **Impact:** Binding `BIND_ADDR=[::1]:3000` rejects all `[::1]:3000` requests (`403`), and binding `BIND_ADDR=127.0.0.1:0` configures `AllowedHosts` for port `0` (`403` for every request).
- **Instruction (`server/src/main.rs`):**
  1. In `main`: `let bind_addr = listener.local_addr().unwrap_or(config.bind_addr);` and pass `bind_addr` to `tracing::info!` and `build_router`.
  2. In `build_router`: add `format!("[::1]:{}", bind_addr.port())` to `AllowedHosts`.
  3. Add an integration test verifying `Host: [::1]:3000` succeeds (`200 OK`).

#### [F-10] Incomplete `?status=` validation message (`L455`)
- **Instruction:** Change `L455` from `"unknown status (expected one of: new, acknowledged, ignored, fixed)"` to `"unknown status (expected one of: all, new, acknowledged, ignored, fixed)"`.

#### [F-12] Server deduplication, zero-copy error wrapping, and graceful shutdown (`L262-L330`, `L630`)
```diff
--- a/server/src/main.rs
+++ b/server/src/main.rs
@@ -257,21 +257,23 @@ async fn require_local_host(
+fn is_json_content_type(headers: &axum::http::HeaderMap) -> bool {
+    headers
+        .get(CONTENT_TYPE)
+        .and_then(|v| v.to_str().ok())
+        .is_some_and(|v| {
+            v.split(';')
+                .next()
+                .unwrap_or("")
+                .trim()
+                .eq_ignore_ascii_case("application/json")
+        })
+}
+
 async fn require_json_content_type(request: Request, next: Next) -> Response {
     if matches!(
         *request.method(),
         Method::POST | Method::PUT | Method::PATCH
     ) {
-        let is_json = request
-            .headers()
-            .get(CONTENT_TYPE)
-            .and_then(|v| v.to_str().ok())
-            .map(|v| {
-                v.split(';')
-                    .next()
-                    .unwrap_or("")
-                    .trim()
-                    .eq_ignore_ascii_case("application/json")
-            })
-            .unwrap_or(false);
-        if !is_json {
+        if !is_json_content_type(request.headers()) {
             return error_response(
                 StatusCode::UNSUPPORTED_MEDIA_TYPE,
                 "Content-Type must be application/json",
             );
         }
     }
     next.run(request).await
 }
@@ -301,25 +303,9 @@ async fn jsonify_error_responses(request: Request, next: Next) -> Response {
-    let is_json = response
-        .headers()
-        .get(CONTENT_TYPE)
-        .and_then(|v| v.to_str().ok())
-        .map(|v| {
-            v.split(';')
-                .next()
-                .unwrap_or("")
-                .trim()
-                .eq_ignore_ascii_case("application/json")
-        })
-        .unwrap_or(false);
-    if is_json {
+    if is_json_content_type(response.headers()) {
         return response;
     }
 
-    let (mut parts, body) = response.into_parts();
-    let _ = axum::body::to_bytes(body, 64 * 1024).await;
+    let (mut parts, _body) = response.into_parts();
```
- **Graceful shutdown (`server/src/main.rs:L630` & `server/Cargo.toml`):** Enable tokio `"signal"` feature in `server/Cargo.toml` and attach `.with_graceful_shutdown(shutdown_signal())` to `axum::serve(listener, app)` so `SIGINT`/`SIGTERM` stops accepting new connections and lets in-flight handlers finish cleanly.

---

### 5.3 Frontend (`web/`)

#### [F-04] Sync progress & report discarded on tab switch (`web/src/App.tsx:L81-L97`, `web/src/Dashboard.tsx:L160-L223`)
- **Root cause:** `App.tsx` conditionally mounts `<DashboardView />` only when `view.kind === "dashboard"`. Switching to **Watchlist** or **AssetDetail** while a sync is running unmounts `DashboardView`, destroying `syncMutation.isPending`, `lastReport`, `syncInfo`, `syncError`, and filter/search state.
- **Instruction:** Lift `syncMutation`, `lastReport`, `syncInfo`, and `syncError` up into `App.tsx` (passing `syncState`, `onSync`, and `onDismissReport` props into `DashboardView`). That keeps the **Sync now** button disabled while running, prevents spurious `409` retries when returning to Dashboard, and preserves `SyncReportSummary` upon completion regardless of navigation.

#### [F-09] QueryClient retries, missing-asset fetch, and Watchlist UX bugs
1. **`web/src/main.tsx:L29`:** Replace `new QueryClient()` with a 4xx-aware retry function so `400`/`404`/`409` errors render immediately without 3 exponential backoff retries (~7s delay):
   ```ts
   import { ApiError } from "./api";

   const queryClient = new QueryClient({
     defaultOptions: {
       queries: {
         retry: (failureCount, error) => {
           if (error instanceof ApiError && error.status >= 400 && error.status < 500) {
             return false;
           }
           return failureCount < 1;
         },
       },
     },
   });
   ```
2. **`web/src/AssetDetail.tsx:L33-L36`:** Add `enabled: asset !== undefined` to `matchesQuery` so viewing a deleted asset does not fire `GET /api/assets/{id}/matches`.
3. **`web/src/ui.tsx:L85-L109` & `web/src/Watchlist.tsx:L48-L408`:**
   - Add optional `onDismiss?: () => void` to `ErrorBanner` (`ui.tsx`) and pass `onDismiss={() => setDeleteError(null)}` (`Watchlist.tsx:L148`) so failed delete errors aren't stuck until another delete attempt.
   - If `editingId !== null` and `assetsQuery.data` no longer contains `editingId` (e.g., deleted in another tab), reset `changeEditingId(null)` and `setForm(EMPTY_FORM)` so saving doesn't surprise-error with `404`.
   - Extract a single `AssetRowActions` component in `Watchlist.tsx` to eliminate desktop (`L247-L300`) vs mobile (`L347-L402`) duplication, restoring the missing `bg-accent-bg` editing highlight (`L316`) and `"Removing…"` pending text (`L360`) on mobile cards.
   - Replace `document.getElementById("asset-name")?.focus()` (`L114`) with a typed `useRef<HTMLInputElement>(null)`.
4. **`web/src/Dashboard.tsx:L105-L158`:** Consider adding subtle filter-context wording around `TelemetryStrip` (e.g., showing `"Active exposures"` vs `"Fixed matches"`), since seeing `Critical: N` / `In CISA KEV: N` in `Fixed` or `Ignored` views can otherwise appear alarming at a glance.

#### [F-12] `MatchTable.tsx` accessibility & dead CSS (`L146`, `L167`, `L182`, `L346`)
- Remove `tabIndex={0}` from non-interactive `<span>` badges (`AliasChips` `L146`, `FixedVersions` `L167`, `KevPill` `L182`)—native `title` tooltips don't open on keyboard focus, so these create dead Tab stops (`aria-label`/`title` alone suffice, or render an actual accessible disclosure if keyboard inspection is needed).
- Remove ineffective `[&_th]:sticky [&_th]:top-0` on `<thead>` (`L346`) inside the unconstrained-height `overflow-x-auto` wrapper (`L344`), keeping `sticky right-0` on the horizontal-scroll `Actions` column (`L370`, `L447`).

---

### 5.4 Build Config & Scripts (`web/vite.config.ts`, `run.sh`, `stop.sh`)

#### [F-13] Proxy port coupling & shell script edge cases
1. **Sync Vite proxy target with `.env` `BIND_ADDR`:**
   - In `web/vite.config.ts` (`L56-L58`), read `const apiTarget = process.env.VITE_API_TARGET || "http://127.0.0.1:3000";`.
   - In `run.sh` (`bootstrap_env`, `L122-L141`), export `VITE_API_TARGET="http://127.0.0.1:$port"` (removing the mismatch warning for custom ports while respecting non-3000 `BIND_ADDR`).
2. **`run.sh` small fixes:**
   - `env_value()` (`L116-L120`): strip optional surrounding single quotes (`s/^'(.*)'$/\1/`) alongside double quotes.
   - `start_frontend()` (`L234`): add `--max-time 5` to `curl -s -o /dev/null --max-time 5 -w '%{http_code}' "$url/api/assets"`.
   - `start_backend()` (`L192`, `L198`): use `${CARGO_TARGET_DIR:-./target}` so custom `CARGO_TARGET_DIR` setups don't fail launching `./target/.../vulnwatch-server`.
3. **`stop.sh` (`L60-L69`):** `check_ports` checks hardcoded `3000 4173 5173`; optionally read custom `BIND_ADDR` port from `.env` if present.

---

## 6. Recommended Execution Sequence

1. **Quick format & core validation fixes (`F-11`, `F-01`):** Run `cargo fmt`, fix `version` trimming in `core/src/models.rs`, add tests.
2. **Parser & DB hardening (`F-03`, `F-02`, `F-08`):** Eliminate `Value` DOM double-parse in `kev.rs`/`osv.rs`, zero-alloc `is_valid_cve_id`, transactional `update_asset` match cleanup, and single-query alias loading in `list_matches`.
3. **Matcher resilience (`F-05`, `F-06`):** Guard `apply_scan_results` against mid-sync deleted assets and prioritize non-`fixed` sticky matches.
4. **Server fixes (`F-07`, `F-10`, `F-12`):** Ephemeral/IPv6 host allow-list, `?status=all` error message, deduplicate `is_json_content_type`, drop `to_bytes`, add graceful shutdown.
5. **Frontend & scripts (`F-04`, `F-09`, `F-12`, `F-13`):** 4xx-aware `QueryClient`, lift sync state to `App.tsx`, gate `AssetDetail` matches query, fix `Watchlist` dismiss/stale-edit/mobile parity, clean `MatchTable` `tabIndex`/`sticky`, wire `VITE_API_TARGET` in `vite.config.ts`/`run.sh`.

---

## 7. Verification Plan

### Automated Verification
Run from workspace root after applying changes:
```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --workspace
cargo audit
cd web && npm audit && npm run build
```

### Required New Regression Tests
- `core/src/models.rs` & `core/src/db.rs`: `"  1.0.0  "` passes validation and stores `"1.0.0"`.
- `core/src/kev.rs` & `core/src/osv.rs`: `"[]"`, `"42"`, and `"not json"` return `Err(AppError::Parse(_))`.
- `core/src/db.rs`: `update_asset` clears matches when `(name, ecosystem)` changes and keeps matches on `notes`-only updates; `list_matches` returns identical aliases using bulk query.
- `core/src/matcher.rs`: asset deleted before `apply_scan_results` does not produce an error; active `acknowledged` sticky match beats a `fixed` sticky match on bridge merge.
- `server/src/main.rs`: `Host: [::1]:3000` returns `200 OK`; `GET /api/matches?status=bogus` mentions `all`.

### Manual End-to-End Checks
1. Test `./run.sh dev` with both default `:3000` and a custom port in `.env` (e.g. `BIND_ADDR=127.0.0.1:3005`).
2. Add an asset with whitespace around the version (`" 4.17.20 "`) and confirm trimmed persistence.
3. Click **Sync now**, navigate to **Watchlist** mid-sync, return to **Dashboard**, and confirm pending state and `SyncReportSummary` remain intact.
4. Edit an asset's package coordinates and verify stale matches clear immediately; inspect Watchlist mobile layout (`< lg`) for edit highlight and `"Removing…"` label.
5. Run `./run.sh` (`prod` on `:4173`), confirm zero CSP violations in DevTools, and stop cleanly with `./stop.sh`.
