# Vuln Watch — Lead Review

Read-only review. No source file was modified. The only files created are this
report, screenshots in `docs/review-screenshots/`, scratch files under
`/tmp/opencode/`, and gitignored build output produced by the Part D commands
the brief instructed me to run (`target/`, `web/dist/`).

- Date: 2026-12-09 (system clock)
- Tree reviewed: `/home/hriishiibanerjee/Documents/Security_Hub/Vuln Watch`
  (core crate, server crate, `web/` frontend, migrations, README, manifests)
- The folder is **not a git repository** (`git status` → “fatal: not a git
  repository”), so “committed” claims could not be verified against history.
- Scale assumed throughout: one person, loopback, tens of assets, per README.

## 1. Tool inventory (Step 1)

### Skills available in this session

Invoked for this review:

- **using-superpowers** — preloaded by the harness; mandated skill-checking
  before action. Followed.
- **code-review** — two-axis (Standards vs Spec) review of a diff since a fixed
  point, via parallel sub-agents. Invoked; adapted: there is no git repo and
  no fixed point, so it was applied as a whole-tree review instead of a diff.
- **ponytail-review** — senior-dev review lens: correct, safe, tested, lean.
  Invoked and used as the findings discipline (concrete case per finding).
- **security-audit** — boundary-first security audit methodology. Invoked in
  guidance/focused mode (not its full six-phase sandboxed workflow): the user
  explicitly directed local builds/tests and running the app locally, which
  takes precedence; I do not claim sandbox controls I did not enforce.
- **ponytail** (mode, from `AGENTS.md`, not invoked via the skill tool) —
  smallest-change mindset applied to suggested fixes.

Available but not invoked, with the review area each would have covered:

- **agentdb-advanced / agentdb-learning / agentdb-memory-patterns /
  agentdb-optimization / agentdb-vector-search** — AgentDB vector/RL/memory
  features. Not applicable: this is a Rust/SQLite app with no vector store.
- **autofix** — apply CodeRabbit PR feedback with approval. No PR/thread
  context exists (no git repo); not used.
- **awesome-harness-engineering** — agent-harness patterns. Not applicable.
- **best-practices / search / plain-writing / redesign-screen** (Mobbin family)
  — Mobbin design research and reporting voice. Not applicable; no Mobbin task.
- **brainstorming** — required before creative work. This is a review, not
  creation; not used.
- **browser-use** — CDP browser control. Superseded by the browse MCP attempt
  plus local headless Chromium fallback (see MCP below).
- **codebase-design** — deep-module design vocabulary. Not needed for a
  correctness/security pass; its concerns were covered manually.
- **coderabbit-autofix / coderabbit-config / coderabbit-review /
  coderabbit-secure** — CodeRabbit review/fix/config/security scans. **Could
  not use**: no GitHub PR, no remote, no CodeRabbit context in this folder,
  and the brief forbids modifying files. No CodeRabbit review was run, and
  none is claimed. Covered manually plus sub-agents instead.
- **context7-mcp** — current library docs. Not invoked: no new library API was
  used or recommended; versions/features were verified against the local
  lockfiles and installed Vite code.
- **craft-anything** — investigate shipped binaries/apps via Craft Anything
  MCP. Not applicable: ordinary source repository (its own skill text says
  skip shipped-artifact tooling for source analysis).
- **cybersecurity-skills-router** — routes security topics to specialist
  skills. Not invoked; **security-audit** was loaded directly and covered
  area B.
- **design-taste-frontend** — anti-slop frontend building. This is a review,
  not a build; not used.
- **diagnosing-bugs / diagnosing-superpowers** — structured bug diagnosis
  loops. Bugs found here were reproducible from code/commands directly;
  covered manually.
- **diagram-design** — generate architecture diagrams. No diagram requested.
- **dispatching-parallel-agents** — parallel independent tasks. Applied in
  spirit: two explore sub-agents ran in parallel with my own work.
- **domain-modeling** — glossary/ADR work. Not applicable.
- **executing-plans** — executing a written plan inline. No plan to execute;
  the user's brief was the plan.
- **finishing-a-development-branch** — merge/PR decisions. No branch exists.
- **forge-app-builder / forge-app-review / forge-connector /
  forge-cost-optimizer / forge-debugger / forge-onboarding /
  forge-security-review** — Atlassian Forge apps. Not applicable.
- **git-guardrails-claude-code** — Claude Code git-safety hooks. Not
  applicable (no git repo; OpenCode session).
- **github-code-review / github-multi-repo / github-project-management /
  github-release-management / github-workflow-automation** — GitHub/PR/release
  swarm tooling. No repo/remote/PR exists here; not used.
- **graphify** — knowledge-graph queries over a codebase (needs
  `graphify-out/`). Not present; covered manually.
- **grilling** — relentlessly stress-test a plan. User asked for a review,
  not a grilling; not used.
- **hf-cli** — Hugging Face Hub CLI. Not applicable.
- **hooks-automation** — Claude Code hook automation. Not applicable.
- **migrate-to-shoehorn** — replace `as` assertions in TS tests with
  @total-typescript/shoehorn. There are no frontend tests; not applicable.
- **opencode** (skill) — questions about OpenCode itself. Not applicable.
- **pair-programming** — driver/navigator modes. Solo review; not used.
- **perfect-docs** — documentation-site target state. Only README accuracy
  was in scope (area E), checked manually.
- **ponytail-audit** — whole-repo one-shot audit report. Related to this task,
  but I used **ponytail-review** plus the user's explicit A–E structure
  instead; not invoked separately.
- **ponytail-debt / ponytail-gain / ponytail-help** — shortcut ledger, savings
  display, reference. Not applicable (no measurement request).
- **pr** — writing a PR body. No PR.
- **prototype** — throwaway prototype to answer a design question. A temp
  reproduction crate under `/tmp/opencode/repro` was used for verification
  instead; the prototype skill was not invoked.
- **reasoningbank-agentdb / reasoningbank-intelligence** — ReasoningBank
  learning systems. Not applicable.
- **receiving-code-review** — handling review feedback given to me. Not
  applicable (I am the reviewer).
- **report** — file an opencode issue via GitHub CLI. Not applicable.
- **requesting-code-review** — dispatch a reviewer for my own work. I am the
  dispatched reviewer; not used.
- **research** — research a question into a repo Markdown file. The brief
  itself defined the research; covered directly.
- **reverse-engineer-anything** — REA-based reverse engineering. Skipped per
  its own scope note: ordinary source-repository analysis.
- **rust-anything** (skill) — port/migrate code to Rust. Project is already
  Rust; review only. Not used.
- **scaffold-exercises** — course exercise scaffolding. Not applicable.
- **security-audit** — see “invoked” above.
- **setup-pre-commit** — Husky/lint-staged setup. Not requested; not used.
- **skill-builder** — create new skills. Not applicable.
- **sparc-methodology** — SPARC multi-agent methodology. Not used; the
  code-review skill's two-axis flow and manual trace governed.
- **stream-chain** — stream-JSON multi-agent pipelines. Not applicable.
- **subagent-driven-development** — execute plans via sub-agents. Partially
  reflected (two explore sub-agents used); not invoked as a workflow.
- **swarm-advanced / swarm-orchestration** — agentic-flow swarm patterns.
  Not used; two focused sub-agents sufficed.
- **systematic-debugging** — bug/test-failure debugging loop. No failing
  tests were encountered; findings were verified directly.
- **tdd / test-driven-development** — test-first feature/bugfix work. This is
  a read-only review; fixes come later. Not used.
- **using-git-worktrees** — isolated worktrees. No git repo and read-only
  constraint; not used.
- **v3-cli-modernization / v3-core-implementation / v3-ddd-architecture /
  v3-integration-deep / v3-mcp-optimization / v3-memory-unification /
  v3-performance-optimization / v3-security-overhaul /
  v3-swarm-coordination** — claude-flow v3 implementation skills. Not
  applicable.
- **verification-before-completion / verification-quality** — evidence-before-
  claims discipline. Applied in spirit throughout (every finding below names
  its evidence); not invoked as separate workflows.
- **wizard** — interactive bash wizard for human-only steps. Not applicable.
- **writing-for-agents** — update AGENTS.md/CLAUDE.md/skills. Not in scope.
- **writing-plans** — write an implementation plan before coding. The brief
  defined the review structure; a proposed fix order is in §6.
- **writing-skills** — create/edit skills. Not applicable.

### Sub-agents available

- **explore** — fast codebase search/analysis. **Used twice**: (1) Rust
  backend deep check (core + server), (2) frontend + hygiene check. Both
  completed; their claims were re-verified by me before inclusion (see
  disagreements in §4 note).
- **general** — general-purpose multi-step agent. Available; not used, the
  two explore agents plus manual work covered the brief.

### MCP servers available (Code Mode catalog)

- **browse** (`tools.browse.*`) — drive the user's real Chrome via the browse
  extension relay. **Retried on request**: `status` still reports
  `paired-offline` / not connected, so this specific relay could not be used.
- **browser** (`tools.browser.*`, the desktop-app browser MCP that appeared
  mid-review) — **used for the browser pass**: tab open, snapshot, click,
  fill, dialog accept, screenshot, console, against Vite on 127.0.0.1:5173
  proxying to the backend on 127.0.0.1:3000 (temp DB). Flows exercised:
  status filters, per-row Ignore/Reopen PATCHes, asset create/edit/delete
  (incl. the native confirm dialog), asset detail, and a full UI Sync.
  Screenshots: `docs/review-screenshots/mcp-asset-detail.jpeg`,
  `mcp-dashboard-after-sync.jpeg`.
- Earlier fallback (before the retry): local headless `google-chrome-stable`
  over CDP with a Node script produced `dashboard-desktop.png`,
  `dashboard-mobile.png`, `watchlist-desktop.png` — retained as the mobile-
  viewport evidence, which the desktop browser tab did not re-shoot.
- **context7** — library documentation lookup. Available; not used (no new
  library API questions; see above).
- **craft-anything** — shipped-software investigation MCP. Available; not
  used (source review, not a shipped artifact).
- **rea** — reverse-engineering MCP (binaries, managed code, browser pages).
  Available; not used (ordinary source repo).
- **rust-anything** — port-to-Rust MCP. Available; not used (already Rust).
- **automation** — scheduled/recurring jobs. Available; not used.
- **generate_image / generate_video** — media generation. Available; not used.
- **opencode** (MCP/Code Mode tools) — session move, worktree create/list/
  remove. Available; not used (no worktree; review in place, read-only).

### Native tools actually used

`read`, `grep`, `glob`-equivalent shell listings, `shell` (cargo/npm/chromium/
curl/sqlite3), `skill`, `subagent`, `execute` (browse discovery + the failed
browse attempt), `write` (this file only). `webfetch`/`websearch`/`question`
were not needed. Areas with no tool coverage were covered manually: Rust
correctness/security (own trace + explore agent), frontend behaviour (own
trace + headless Chromium + explore agent), repo hygiene (own shell checks).

## 2. Executive summary — top 5 issues

1. **VW-01 (Medium, security): `POST /api/sync` can be triggered by any
   cross-origin “simple request”** — it is the one mutating route exempt from
   the JSON Content-Type guard, and I verified a no-body POST with
   `Origin: https://evil.example` and `Content-Type: text/plain` executing a
   full sync.
2. **VW-02 (Medium, real bug): the duplicate-group representative flips when
   group membership changes between syncs** (not when order shuffles),
   orphaning the old match as Fixed and losing Acknowledged/Ignore status and
   `first_seen`; reproduced against the real core library.
3. **VW-03 (Medium, real bug): truncated OSV pagination (10-page cap) is
   returned as a successful complete scan**, so matches on unfetched pages
   are marked Fixed — the one path where “failed/incomplete query” still
   changes state, despite the otherwise sound failed-query design.
4. **VW-04 (Low, security weakness + contract break): error responses are not
   uniformly `{"error":...}` and sync reports embed raw driver/network error
   strings** — Axum extractor rejections are plain text (verified live), and
   `SyncReport.kev_warning/errors` interpolate raw `AppError` text, contrary
   to the README's “never returned to clients” claim.
5. **VW-05 (Low, real bug): the API lets a direct PATCH resurrect a Fixed
   match to new/acknowledged** — the server only rejects `fixed` as a target
   value and never checks current status (verified live); VW-06 (empty
   alias/fixed-version corruption, also reproduced) is next in line.

No Critical or High findings. The core security design (parameterized SQL,
Host allow-list, Content-Type guard on body routes, no CORS, HTTPS-only
client with streaming caps, transactional applies) is genuinely sound; the
close calls are documented in §4.

## 3. Findings

Severity scale: Critical / High / Medium / Low / Info. Type separates “real
bug”, “security weakness”, “hardening idea”, “nice to have”. “Verified by”
summarises the concrete evidence; file:line is the anchor a fixer should open
first.

| ID | Sev | Type | Area | Location | What is wrong | Verified by | Suggested fix (described only) | Status |
|---|---|---|---|---|---|---|---|
| VW-01 | Medium | security weakness | B | `server/src/main.rs:234-235`, `304-307`, `438-450`; `web/src/api.ts:218-221` | `POST /api/sync` is exempt from the JSON Content-Type guard and the handler ignores Content-Type/Origin. A cross-site page can send a no-preflight simple POST (no body, `text/plain`, form, `sendBeacon`) directly to `http://127.0.0.1:<port>/api/sync`; the allowed Host passes because the browser targets loopback itself. Response is unreadable cross-origin (no CORS), but the full KEV+OSV sync executes, holds the sync lock, and can be retriggered in a loop by a persistent page. README already discloses this residual risk (`README.md:271-274`). | Live curl against temp DB: `POST /api/sync` with `Origin: https://evil.example`, `Referer` evil, `Content-Type: text/plain`, no body → `200` and a real sync report (`assets_ok:9`), KEV catalog replaced (1815 rows). Code trace agrees. | Put sync inside the Content-Type guard and make the frontend send a JSON body (`{}` with `Content-Type: application/json`); a cross-origin `application/json` request needs a preflight, which gets 405 with no CORS headers and dies. Keep Host check as the rebinding defense. | fixed |
| VW-02 | Medium | real bug | A | `core/src/matcher.rs:149-192` (grouping), `215-222` (representative = min member id), `408-427` (vanished → Fixed) | Representative is stable under input *order* shuffles, but not under group *membership* changes: if sync 1 returns only PYSEC-x for an issue and sync 2 also returns GHSA-y (smaller id), the match moves to GHSA-y as `new`; the PYSEC match becomes Fixed (if New/Acknowledged) and its status/`first_seen` do not transfer. Reverse flip when the smallest member is withdrawn/disappears. Acknowledged/ignored history is lost or, for Ignored, a dismissed issue reappears as a fresh alert under the new representative. | Temp crate (`/tmp/opencode/repro`) against the real core: sync1 PYSEC only → ack it; sync2 GHSA+PYSEC → outcome `{new_matches:1, newly_fixed:1}`, PYSEC `Fixed`, GHSA `New`, ack gone. Existing tests only cover shuffling (`matcher.rs:1072-1092`). | Carry state across a flip inside the same transaction: when applying a group, look for an existing match for this asset whose vuln id/aliases intersect the group ids, and transfer its status (except Fixed→New rule) and `first_seen` to the new representative (retire the old row). Add a composition-change test next to the shuffle test. | fixed |
| VW-03 | Medium | real bug | A/B | `core/src/osv.rs:37-38`, `96-121`, `327-332`; `core/src/matcher.rs:284-292`, `408-427` | `query_osv_counted` stops at `MAX_PAGES = 10` even if OSV still returns a `next_page_token`, drops the token, and returns `Ok(partial)`. `apply_scan_results` then treats every absent New/Acknowledged match as vanished and marks it Fixed. A repeated/looping token burns the page budget the same way. This is the exception to “a failed OSV query must never mark matches Fixed”: the query did not fail, it was silently truncated. No truncation flag reaches `SyncReport`. | Code trace (loop + `next_page_token` pure function + apply semantics). The unit test at `osv.rs:588-604` enshrines “stop at limit” but never asserts completeness. Not reproduced against a live paginated OSV (would need a mock; none exists). | Treat “token still present at page limit” as a failed query: return `Err` from `query_osv_counted` (reusing the existing untouched path in `record_scan_outcome`), or add a `truncated` flag to `OsvQueryResult`/`SyncReport` and skip apply. Err is the smaller change. | fixed |
| VW-04 | Low | security weakness | B | `server/src/main.rs:329-342`, `356-360`, `405-409` (extractor rejections); `core/src/matcher.rs:500-513`, `565-571`, `585-591`; `core/src/error.rs:20-30`; `server/src/main.rs:449-450` | Two breaks in the documented error contract (`README.md:120-123` “always `{"error":...}`”, `:215-218` “clients never see driver/SQL/network messages”): (a) Axum extractor rejections bypass `ApiError` and return plain text (malformed JSON 400 with serde message, missing-field/unknown-variant 422, bad query 400, oversized 413, unmatched 404/405 empty body). No paths/SQL leaked in these, only field names and serde messages. (b) Sync success returns `SyncReport` verbatim, whose `kev_warning`/`errors` interpolate raw `AppError` Display text (`database error: …`, `network error: …` with sqlx/reqwest strings). Ordinary 500s are correctly generic (`main.rs:176-188`); sync errors are the exception. | Live curls: `{bad json` → `400 text/plain "Failed to parse the request body as JSON: key must be a string at line 1 column 2"`; missing field → `422 … missing field 'ecosystem'`; `?asset_id=abc` → `400 text/plain`; 20 KB body → `413 text/plain`; `/api/nope` → `404` empty. (b) by direct code trace of the format strings into the serialized report (no live failure induced). | (a) Parse bodies from `Bytes` manually for the three body endpoints (or equivalent rejection mapping) so every error is `{"error":...}`; (b) log raw sync-caused errors server-side and put generic per-asset messages in the report (asset id/name are the caller's own data and fine to keep). | fixed |
| VW-05 | Low | real bug | A/B | `server/src/main.rs:405-424` (target-only check), `core/src/db.rs:667-689` (unconditional UPDATE) | PATCH rejects `status:"fixed"` as a target but never checks the match's current status. A direct API call can resurrect a Fixed match to `new`/`acknowledged`/`ignored` (frontend hides actions on fixed rows, but the API is the enforcement point the DB comment assigns to the caller). Next sync re-fixes it if still absent, masking the tamper. | Live against temp DB with a seeded Fixed match: `PATCH {"status":"new"}` → `200`, and after resetting to fixed, `{"status":"acknowledged"}` → `200`. | In `patch_match`, load the current match (404 if absent) and reject transitions *from* Fixed with 400; or fold `AND status != 'fixed'` into the UPDATE and map zero rows to the fixed-specific error after a existence check. | fixed |
| VW-06 | Low | real bug | A | `core/src/osv.rs:295-301` (fixed events), `306-308` (aliases); `core/src/db.rs:84-93`, `397` (join/split `", "`), `392-395`; `core/src/matcher.rs:130-132` | Parser accepts empty-string aliases and fixed versions, and fixed strings containing `", "`. Consequences: records sharing alias `""` group into one match; a lone `""` fixed version makes `has_fix()` true in-memory (priority computed) but round-trips through storage as “no fix”; `"1.0, 2.0"` splits into two displayed fixed versions. DB layer strips alias==own-id but not empty; storage format assumes commas never occur, which only the OSV parser could guarantee and doesn't. | Temp repro crate: two unrelated records both alias `""` → 1 match (`GHSA-a`); fixed `["1.0, 2.0",""]` parsed `has_fix=true`, stored/reloaded as `["1.0","2.0",""]`. | Normalize at parse time in `record_to_vulnerability`: drop empty/whitespace aliases and the record's own id; drop empty fixed versions and fixed values containing `", "` (or better, migrate storage to a real list encoding — larger; dropping is the small step). Add fixture tests. | fixed |
| VW-07 | Low | real bug (config-conditional) | B | `core/src/db.rs:115-132` (pool size pass-through), `server/src/main.rs:480` (always 8), `99-102` (memory URL recognised) | `DATABASE_URL=sqlite::memory:` with the production pool size 8 gives each connection a private empty database. Migrations land on one connection; concurrent requests on others fail with “no such table”. Sequential use usually reuses one connection and works, which makes it flaky rather than always-broken. | Live: second instance on 127.0.0.1:3011 with `sqlite::memory:` — 24 parallel `GET /api/assets`: 4×200, ~20×500; server log `database error: … no such table: assets`, client correctly generic. | Force `max_connections = 1` for the `sqlite::memory:` case inside `db::connect` (ignore the caller's value), matching what every test helper already does manually. | fixed |
| VW-08 | Low | hardening idea | A/B | `core/src/osv.rs:33-38`, `91-121`; `core/src/kev.rs:77-91`; `core/src/matcher.rs:147-149`; `server/src/main.rs:304-307`, `445-448` | Byte caps are per-response (16 MiB KEV, 32 MiB/page × 10 pages OSV) with no aggregate record/string caps: ids, aliases, severity, CVSS vector, and fixed-version strings from OSV are unbounded in count and length (only summary is capped at 500 chars, `osv.rs:42`, `264`). A hostile/buggy upstream (or a redirect to one) can force large parsed vectors, then quadratic grouping (`matcher.rs:147`) and per-alias KEV lookups/inserts (`db.rs:314-328`, `439-446`) while holding the sync lock with no overall sync timeout. KEV replacement likewise inserts row-by-row inside one transaction. Likelihood is low: fixed HTTPS endpoints, valid TLS, 3-redirect limit, personal scale. | Code trace + reqwest feature check (`cargo tree -f "{p} features={f}" -i reqwest` → `rustls,json` only, no compression features, so no decompression-bomb path; caps apply to streamed chunks). No live hostile-feed test (no mock server in-tree). | Cheap caps at parse time: max records per asset query (error → untouched path), max id/alias/severity/vector/fixed lengths (skip or truncate record), and treat overflow like VW-03. Defer batching KEV inserts unless catalog size grows. | skipped |
| VW-09 | Low | real bug | C | `web/src/MatchTable.tsx:55-84`, `186`, `238-243`; `README.md:71-73` | Per-row pending uses one shared `useMutation`; `pendingId` is the *latest* mutation's variables. Click row A (A disables), then row B before A settles: pending flips to B and A's buttons re-enable mid-flight, so a second click on A races the first PATCH and final status depends on arrival order. Synchronous double-click in one tick also fires both mutations before React re-renders the disabled state. Severity is Low (I disagree with the sub-agent's Medium): local PATCHes are fast and idempotent, and invalidation refetch shows server truth after. | Code trace of `usePatchMatchStatus`. Live headless-Chrome CDP test: clicking Acknowledge on two rows in the same JS tick left all buttons enabled at check time (React had not yet flushed pending state). A timed mid-flight repro was not done (localhost PATCH completes too fast to hold open without a delaying proxy). | Track a `Set<number>` of in-flight ids (add on mutate, remove on settle) or give each row its own mutation component. Keep the per-row error map as is. | fixed |
| VW-10 | Low | real bug | C | `web/src/Dashboard.tsx:61-76`; `server/src/main.rs:365-377`; `core/src/db.rs:558-566` | The “All” filter merges four separate status requests (`Promise.all`). Between requests, another tab/sync can move a match (`new`→`acknowledged`), so the merged list can contain the same match twice (duplicate React keys, `MatchTable.tsx:191`) or omit it until refetch; one failed leg rejects the whole query. Sort order itself is correct for a consistent snapshot (verified comparator vs server ranks). | Code trace. The core already has `MatchStatusFilter::All` (`db.rs:560`) — only the HTTP layer lacks an “all” value. Race itself not live-reproduced (needs a concurrent mutation mid-merge). | Smallest fix is server-side: map `?status=all` to `MatchStatusFilter::All` in `status_filter`, extend the frontend param type, and delete the four-request workaround. | fixed |
| VW-11 | Low | hardening idea | C | `web/vite.config.ts:23-26`, `30-34`; `web/dist/index.html` (built) | Production CSP is strong where it counts (`default-src 'self'`, `script-src 'self'` with no inline/eval, `object-src 'none'`, `base-uri 'self'`) but looser than its own comment claims (“every fetch category locked to 'self'”): `connect-src 'self' ws: wss:` allows WebSockets to *any* host (prod app needs none — HMR is dev-only and dev has no CSP), `style-src 'unsafe-inline'` is unneeded (no `style={` props exist), `img-src`/`font-src data:` are unused. The plugin replaces `</head>`, so in the built file the module script and stylesheet tags precede the meta (trusted same-origin bundles; defence-in-depth only). Meta CSP cannot enforce `frame-ancestors` (comment acknowledges); no header-based framing protection exists anywhere — that depends entirely on how `dist` is served, which is itself undocumented (VW-12). | Built `web/dist/index.html` inspected (meta present, after script/link tags); `grep style={` → none; policy string read at `vite.config.ts:23-26`. | Drop `ws: wss:` (and `data:` where unused) from the prod policy; test removing `'unsafe-inline'` from `style-src` against the built app before committing to it; insert the meta immediately after `<head>`; when serving `dist`, send `Content-Security-Policy` + `X-Frame-Options: DENY` as real headers if the host allows it. | fixed |
| VW-12 | Low | real bug (docs/deployment) | C/E | `README.md:54-56`; `web/package.json:9`; `server/src/main.rs:280-318`; `web/src/api.ts:168-221` | “Production build: output in `web/dist/`, CSP injected” never says how to serve it. The Axum server has no static route, and the frontend calls relative `/api/...`, so `dist` on a generic static origin calls the wrong origin (and prod CSP `connect-src 'self'` forbids the API cross-origin anyway). Working incantations (`npm run preview`, same-origin reverse proxy to :3000) are undocumented. | Router contains only `/api/*` routes; `curl` to the API server `/` behaviour and code trace; preview script exists but README never mentions it. | Document `npm run preview` (which proxies? verify) or a same-origin proxy snippet in README's “Frontend (production)” paragraph, and state the required `Host`/origin assumptions. | fixed |
| VW-13 | Low | real bug | C | `web/src/Dashboard.tsx:121-124`, `140-164`, `188-198`, `250-270`; `web/src/App.tsx:56-65` | Sync UI state is component-local and goes stale: a previous `lastReport` is not cleared when a new sync starts or fails (old report renders beside the new error); `hasSynced` is set true on any HTTP-200 report even if every asset failed, so the empty state can claim “Nothing currently affects your watchlist” when OSV queries failed and proved nothing; navigating away mid-sync unmounts Dashboard, losing spinner/report (returning shows an enabled button that then gets the server 409 info path instead). | Code trace of state lifecycle + conditional rendering in `App.tsx`. | Clear `lastReport` at sync start and on error; gate the “nothing affects” sentence on `assets_failed === 0` (or word it conditionally); optionally lift sync state into React Query/cache so it survives unmount. | fixed |
| VW-14 | Low | real bug | C | `web/src/App.tsx:19-22`, `57-64`; `web/src/AssetDetail.tsx:23-26`, `40-49`; `web/src/Dashboard.tsx:120-129`, `226-231` | Stale snapshots: AssetDetail renders name/version/notes from the `Asset` object captured at click time and only refetches matches — an edit in another tab shows old fields (and a deleted asset's header persists over a matches error). Dashboard keeps a deleted asset's id in its filter select (value matches no option) and silently hides assets-query failure (no error branch for `assetsQuery`, only `matchesQuery` at `Dashboard.tsx:237-248`), leaving just “All assets”. | Code trace. There is no `GET /api/assets/{id}` route, which is why the snapshot exists. | Refetch the asset itself in AssetDetail (add a single-asset GET, or find it in the `["assets"]` cache); reset `assetFilter` when the selected id leaves the list; render an `assetsQuery` error+retry like the matches one. | fixed |
| VW-15 | Low | real bug | C | `web/src/Watchlist.tsx:73-95`, `97-128`, `210-277`, `320-341` | Watchlist pending states don't gate each other: form inputs stay enabled during save (success then wipes in-progress typing and any newer edit target, since `beginEdit` can retarget the form mid-save and `onSuccess` unconditionally resets); Edit/Details stay enabled during save/delete (Details can open a row being deleted; PUT and DELETE for the same row can race). Delete buttons are correctly disabled globally (`:182`, `:334-338`) — the gap is save-vs-edit/delete. | Code trace of mutation closures (`editingId` read by `mutationFn` at call time, reset in `onSuccess:76-81`). | Disable inputs + Edit/Details while `saveMutation`/`deleteMutation` pending; capture the target id in mutation variables; only reset the form if still editing that same id. | fixed |
| VW-16 | Low | real bug (a11y) | C | `web/src/MatchTable.tsx:28-33`, `87-94` | “High” badge is white `text-xs font-semibold` on Tailwind orange-500 (`#f97316`): measured contrast **2.80:1**, below WCAG AA 4.5:1 for normal text (12px semibold is not “large”). All other badges pass AA: Critical 4.83, UpdateNow 10.74, Low 12.01, KEV 6.47, status badges 6.20–8.49, links 6.70 (computed with the WCAG relative-luminance formula; visible in the desktop screenshot). | Computed ratios per badge pair; screenshot `dashboard-desktop.png` shows the faint High badge. | Darken High to orange-700 (`#c2410c`, white text = 5.18:1) or use neutral-900 text on orange-500 (6.40:1); re-measure after. | fixed |
| VW-17 | Low | hardening idea (a11y) | C | `web/src/MatchTable.tsx:151`, `172-180`, `198-204`, `234-244`; `web/src/Watchlist.tsx:136`, `162-171`, `320-341`; `web/src/Dashboard.tsx:181`, `235`; `web/src/AssetDetail.tsx:54`; `web/src/index.css:1-3` | Bundle of small a11y gaps: every row renders identical “Acknowledge/Ignore/Reopen” and “Details/Edit/Delete” buttons with no `aria-label` row context (screen-reader button lists are indistinguishable); table headers have no `scope="col"`/caption; loading paragraphs have no `role="status"`/`aria-busy`; no `focus:`/`focus-visible:` classes anywhere (grep: only a `.focus()` call) so focus indication is browser-default only; full fixed-version hashes and the KEV meaning exist only in non-focusable `title` spans (unreachable by keyboard/touch); the sync spinner animates with no `motion-reduce` handling. | Greps (no `focus:` classes, no `aria-label` on row buttons, no breakpoints — see VW-18); accessibility tree from snapshot code reading; title-only spans at lines cited. Not tested with a screen reader. | Add per-row `aria-label`s including vuln/asset id, `scope="col"`, `role="status"` on loading text, a `focus-visible:ring` utility on interactive elements, `motion-reduce:animate-none` on the spinner, and make full fixed-version/KEV text available accessibly (e.g. `tabIndex={0}` with `aria-label`, or visible sr-only text). | fixed |
| VW-18 | Low | real bug (responsive) | C | `web/src/MatchTable.tsx:168-180`; `web/src/Watchlist.tsx:162-171`; no breakpoint classes in `web/src` (grep `sm:\|md:\|lg:` → none) | At phone width the page itself does not overflow (document `scrollWidth == clientWidth == 390` in CDP), but the 9-column match table scrolls horizontally *inside* its container, so Status is clipped and the primary Actions column starts off-screen — verified visually. Function remains reachable by horizontal scroll; usability on mobile is poor. | Headless Chrome CDP at 390×844: `dashboard-mobile.png` shows clipped status badge and scrollbar; measurements `390/390/390`. | Sticky right Actions column, or hide secondary columns (Severity/Aliases) below a breakpoint and/or card layout on small screens. Smallest: `hidden md:table-cell` on Severity+Aliases and sticky actions. | fixed |
| VW-19 | Info | nice to have | C | `web/src/main.tsx:7-9`; `web/src/Dashboard.tsx:131-136`; `web/src/api.ts:120` | React Query is used correctly for keys/invalidation (checked OK in §4) but with defaults: no `placeholderData`, so switching to an uncached filter blanks the table behind “Loading matches…”, and background refetches are invisible; query functions never forward an abort signal to `fetch`, so stale fetches keep running (wasted work only — keying prevents wrong-filter data). No frontend test runner exists at all (`web/package.json:5-10` scripts are dev/build/preview/typecheck), so VW-09/VW-10/VW-17 behaviours are untested except by typecheck. | Code/grep trace. | Add `placeholderData: keepPreviousData` + an `isFetching` indicator on filter switch; thread React Query's `signal` through `api.ts` `request()`; consider one small component test for `usePatchMatchStatus` pending behaviour if a runner is ever added. | deferred |
| VW-20 | Info | nice to have (docs) | C/E | `web/vite.config.ts:49-55`; `README.md:74`, `79-81` | Three doc slips: (a) the Vite-proxy comment claims there is no Host rewrite, but the string shorthand `"/api": "http://127.0.0.1:3000"` expands to `changeOrigin: true` in Vite 8.4.2 — the setup *works because* of that rewrite (live proxy curl → 200); refactoring to object form following the comment would break dev with 403s. (b) README says “CVE/GHSA ids link out” — only the primary id is linked; aliases render as plain text (`MatchTable.tsx:214-218`). (c) Screenshot section is honestly labelled placeholders — fine, noted for completeness. | Installed Vite code `web/node_modules/vite/dist/node/chunks/node.js:21292-21297` (`typeof opts === "string"` → `{target, changeOrigin: true}`); live `curl http://localhost:5173/api/assets` → 200 through the proxy. I believe the installed-code reading over the comment. | Fix the vite.config comment to credit `changeOrigin: true`; either link CVE/GHSA aliases too or soften the README sentence. | fixed |
| VW-21 | Info | nice to have | A/C | `core/src/db.rs:217-238` (update_asset); `web/src/Watchlist.tsx:73-83`; `web/src/AssetDetail.tsx:52` | Editing an asset's name/version updates only the asset row; its existing matches (from the old package/version) remain labelled “Active matches” until the next sync. Probably intended (sync is the refresh step), but nothing in the UI says “changed since last sync”, so the detail view can mislead. | Code trace (no match invalidation on PUT; frontend save invalidates queries but server state is unchanged until sync). | Optional: a “edited — sync to refresh matches” hint after a successful edit, or a README sentence. Do not auto-delete matches (would destroy ack/ignore history on typo fixes). | skipped |
| VW-22 | Info | hardening idea (deps) | B/D | `core/Cargo.toml:10` (chrono), `server/Cargo.toml:15-16` (tower), `web/package.json:1-26` | Dependency hygiene: `cargo audit` warns chrono is unmaintained (RUSTSEC-2026-0543, no fixed upgrade; sqlx also depends on chrono, so dropping the direct dep alone does not remove it — monitor, do not churn). `tower` (util for `oneshot`) is a production dependency used only in `#[cfg(test)]` (`server/src/main.rs:547`, `595`) — belongs in dev-dependencies. Web package.json pins exact versions and the lockfile matches (good), but there is no `engines`/`packageManager`/`.nvmrc`, while installed Vite requires Node `^20.19.0 \|\| >=22.12.0` — a fresh clone on older Node fails cryptically. `cargo tree -d` shows multi-version duplicates (base64 0.22/0.23, hashbrown 0.16/0.17, syn 2/3) from the sqlx-vs-hyper ecosystems; audit reports no vulnerability in them. | Command output in §5; `web/node_modules/vite/package.json` engines field; manifest reads. | Move `tower` to `[dev-dependencies]`; add `engines` (and optionally `.nvmrc`) to `web/package.json`; track chrono's successor decision in one place rather than swapping crates now. | fixed |
| VW-23 | Info | hardening idea (repo) | E | `.gitignore:1-7`; `README.md:240-241` | No git repository exists in this tree, so “`.env` and `*.db` are gitignored; `Cargo.lock` is committed” is **UNVERIFIED** as history — what is true locally: no real `.env` present, `vulnwatch.db*` present but matching ignore patterns, both lockfiles present. Ignore patterns miss common variants (`.env.local`, `.env.production`, `*.sqlite3`, `*.db-journal`) via a future `git add -A`; and sharing the folder as a zip/tar bypasses `.gitignore` entirely, shipping the live DB/WAL (personal watchlist data) with it. | `git status` fatal; `ls -a` (no `.env`); `.gitignore` read; narrow secret/path grep over source+README → no hits (only the `/home/` leak-guard string literal in a server test, `main.rs:609`). | When a repo is initialised: add `.env.*` with `!.env.example`, `*.sqlite3*`, `*.db-journal`; keep DB/WAL out of shared archives (or document removing them first). | fixed |
| VW-24 | Info | nice to have | C | `web/index.html:1-18` (no icon link) | No favicon: every dev/prod load 404s `/favicon.ico` (the one console error seen in headless Chrome; also curl-verified 404 on both ports). Cosmetic only. | CDP console capture (`Failed to load resource: 404`) + curl status checks. | Add an inline SVG favicon (`<link rel="icon" href="data:,...">`) to `index.html`. | fixed |

### Tool disagreements (and what I believe)

- **Custom Content-Type guard vs Axum's Json extractor** on
  `application/json ; charset=utf-8` (space before `;`): the guard passes it
  (split + trim, `main.rs:245-251`), the extractor rejects with 415. I believe
  the extractor — it is the code that actually parses — and the disagreement
  fails **closed**, so it is a contract wart (VW-04), not a bypass.
- **Sub-agent vs me on VW-09 severity**: the frontend sub-agent called the
  per-row pending race Medium; I rate it Low (fast, idempotent local PATCH;
  refetch reveals server truth). The bug itself is real either way.
- **Sub-agents vs my first pass on VW-03**: neither of us initially flagged
  pagination truncation; the backend sub-agent caught it, I re-traced the
  code and agree it is Medium. Included as a finding of this review.
- **`cargo audit` exit 0 with a warning**: audit treats the chrono
  unmaintained notice as an allowed warning. I report it as Info (VW-22),
  not as a vulnerability, because no advisory describes an exploitable flaw.
- **Browse MCP (`tools.browse`) vs desktop browser (`tools.browser`) vs
  headless fallback**: the extension relay is still paired-offline; the
  desktop-app browser namespace connected and was used for the retry pass
  (filters, PATCH clicks, CRUD, dialog, sync, screenshots). The earlier
  headless-CDP screenshots remain the mobile-viewport evidence. Each is
  labelled where cited so the driver is never misclaimed.

## 4. What I checked and found NO problem with (coverage)

Backend correctness (Area A):

- **Priority rules**: `compute_priority` (`matcher.rs:60-83`) matches README
  exactly (KEV → Critical; CRITICAL/HIGH label case-insensitive whole-string
  → High; has fix → UpdateNow; else Low). Exhaustive truth-table test passes.
  Merged group facts (any-member KEV via OR, any promoting label, any fix)
  are computed before priority (`matcher.rs:330-341`, `236-255`).
- **Representative stability under reordering**: BTreeSet grouping +
  `min()` member id + groups sorted by representative before writing makes
  OSV result order irrelevant (verified by existing shuffle tests and my
  reading). The flip risk is membership change only (VW-02).
- **Status/`first_seen` preservation on re-sync (same representative)**:
  match upsert (`matcher.rs:368-383`) updates only priority/rank, preserves
  status except explicit Fixed→New, and never mentions `first_seen`.
  Vanished-match sweep only touches New/Acknowledged, never Ignored
  (`matcher.rs:408-427`). Tests cover ack preservation, ignored preservation,
  fixed revival with original `first_seen`, KEV escalation.
- **Failed OSV query path**: `sync_all` → `record_scan_outcome`
  (`matcher.rs:561-594`) returns before `apply_scan_results` on `Err`;
  partial pagination results are discarded on later-page errors (`osv.rs`
  `?` propagation). Byte-for-byte untouched test passes. Sole exception is
  VW-03 (truncation reported as Ok).
- **Transaction boundaries / deadlock**: `replace_kev_cves` (DELETE+INSERTs,
  one tx, empty refused — `db.rs:260-295`), `upsert_vulnerability_on` on the
  caller's connection with KEV recomputation on that same connection
  (`db.rs:382-449` — the pool-mid-transaction second-connection trap is
  explicitly avoided and commented), `apply_scan_results` does all reads/
  writes on `&mut tx` (`matcher.rs:317-430`). No pool use inside an open tx
  found in production code; rollback is by drop-without-commit on every `?`
  path. `get_vulnerability`/`list_matches` run sequential pool queries
  without holding a connection — a concurrent sync could show a transient
  alias snapshot mismatch; at personal scale this is a non-issue, not a
  finding.
- **Panic surface**: production code (before each file's `#[cfg(test)]`)
  contains no `unwrap()`/`expect()`/`panic!`/`unsafe` — verified by scripted
  scan; remaining hits are `unwrap_or*` fallbacks and tests. Indexing is
  guarded (`kev.rs:176-179` length check before `parts[0..2]`;
  `matcher.rs:181` non-empty check; member indices generated from the same
  slice). The only production cast is `rows_affected() as usize`
  (`matcher.rs:427`) on a single-row UPDATE. README's claim here is backed.
- **Stored-enum robustness**: corrupt DB enum text maps to `AppError::Database`,
  not a panic (`db.rs:64-82`, `matcher.rs:346-357`, `412-413`).

Backend security (Area B):

- **SQL**: every statement in `db.rs`/`matcher.rs` is a static string with
  `?` binds; `list_matches` binds `Option`s into constant clauses
  (`db.rs:578-626`). No `format!`/concatenation into SQL found anywhere
  (grep-verified; all `format!` hits build error strings or test URIs).
- **Outbound HTTP**: one client config (`kev.rs:62-72`) — HTTPS-only
  (including redirects), rustls, 30 s total / 10 s connect, redirect limit
  3, fixed endpoint constants (`kev.rs:25-26`, `osv.rs:31`), non-2xx
  rejected before parsing, streaming caps on bytes actually received
  (`kev.rs:77-91`, Content-Length never trusted), OSV page cap + 10-page
  stop. Resolved reqwest features are `rustls,json` only — no
  gzip/brotli/deflate, so no decompression-bomb path. Cross-host HTTPS
  redirects are allowed within the limit (residual hardening note inside
  VW-01's area; not separately rated).
- **Inbound validation**: allow-list + length caps in `NewAsset::validate`
  (`models.rs:171-232`), re-validated at the DB layer (`db.rs:173`, `220`);
  inputs are unicode-aware (char counts, `is_alphanumeric` includes
  non-ASCII letters — harmless, OSV just won't match) and control characters
  in notes are rejected except `\n`/`\t`, so asset name/version cannot inject
  newlines into sync error strings or logs. Validation error echoes contain
  only the caller's own submitted value, returned as JSON (escaped), not logged.
- **Host allow-list**: exact case-insensitive match to
  `127.0.0.1:<port>`/`localhost:<port>` (`main.rs:213-230`, `271-274`),
  missing → 400, wrong → 403. Live-tested bypass attempts all fail closed:
  trailing dot, port-less, `[::1]:3000`, bare `::1`, `0.0.0.0`, integer-IP
  (`2130706433`), octal-IP, wrong port, `127.0.0.1:3000.`. `LOCALHOST:3000`
  passes by design (DNS names are case-insensitive; not a bypass).
  Duplicate Host headers: first value wins consistently (live-tested both
  orders) — a browser rebinding attack sends its own single Host and cannot
  prepend a loopback one. IPv6 bind (`[::1]:3000`) would be unusable
  (Host never matches the allow-list) — fail-closed functionality wart,
  default bind is unaffected.
- **Content-Type guard**: on POST/PUT/PATCH body routes, first-`;`-token
  trimmed + case-insensitive (`main.rs:236-261`). Live-tested 14 variants:
  `application/json`, case variants, `;charset=`, trailing space/semicolon,
  and `; boundary=` pass and parse; `text/plain`, `application/jsonx`,
  missing, comma-joined, and the `text/*`-first duplicate fail 415 before
  handlers. Duplicate CT: first value wins in both guard and extractor
  (consistent). The one guard/extractor disagreement fails closed (see §3
  disagreements). Method-override headers (`X-HTTP-Method-Override`) are
  ignored by routing — live-tested, asset not deleted, 405s as expected.
- **CORS**: no CORS layer (`tower-http` compiled with `timeout` only,
  `server/Cargo.toml:19`); live `Origin: https://evil.example` responses
  carry no `Access-Control-*` headers and a preflight-shaped OPTIONS gets
  405. Cross-origin pages cannot read responses.
- **Body/timeout limits, sync lock**: 16 KiB `DefaultBodyLimit` (live 413),
  30 s `TimeoutLayer` on all non-sync routes, sync excluded by design,
  `try_lock_owned` → immediate 409 (`main.rs:438-457`), lock guard moved
  into the spawned task so client disconnect cannot abandon or half-apply a
  sync (per-asset transactions back this up).
- **Error leakage (ordinary paths)**: handler 500s are generic
  “internal server error” with the real cause logged only (`main.rs:176-188`);
  unknown status values are not echoed (`main.rs:365-377`); NotFound
  messages contain only numeric ids. The live `sqlite::memory:` failure
  above confirmed clients see the generic body, not “no such table”.
- **Config/startup**: `.env` loaded via dotenvy with loopback defaults
  (`main.rs:80-93`); non-loopback bind logs a loud warning (`:510-515`);
  resolved DB path + bind logged at startup. `create_if_missing(true)`
  typo risk is real but disclosed in README (`:259-261`) — accepted design
  for a local tool, worth one line in any future hardening pass
  (`db.rs:122`).
- **Dependencies**: `cargo audit` clean apart from the chrono-unmaintained
  warning (VW-22); no yanked/vulnerable crates reported; feature sets are
  lean (sqlx without network drivers, reqwest rustls-only, axum
  http1/json/query/tokio only).

Frontend (Area C):

- **XSS**: no `dangerouslySetInnerHTML`/`innerHTML`/`eval`/`document.write`
  in `web/src` (grep; only a comment mentions the term). All API strings are
  React text nodes. Live proof: seeded summaries/notes containing
  `<img src=x onerror=alert('xss-probe')>` and `<script>alert('summary-xss')`
  rendered as visible text in the dashboard/watchlist screenshots; DOM dump
  shows no such elements created (`table script` count 0). `title={version}`
  and `window.confirm(asset.name)` are attribute/dialog-text sinks, not HTML.
- **Links**: only two `href` sinks, both gated by anchored patterns
  (`MatchTable.tsx:110-111`), hardcoded HTTPS hosts, `encodeURIComponent`,
  `rel="noopener noreferrer"`, `target="_blank"`; non-matching ids render
  as plain text. A `javascript:` or quote-breaking id cannot become an href.
- **CSP strengths**: built `dist/index.html` carries the meta policy;
  `script-src 'self'` (no inline/eval), `object-src 'none'`, `base-uri
  'self'`, `default-src 'self'` are correct. Looseness is VW-11.
- **React Query keys/invalidation**: dashboard key includes filter+asset
  (`Dashboard.tsx:134`), asset detail uses `["matches","asset",id]` (no
  collision with filter names), prefix invalidation `["matches"]` correctly
  covers both views for patch/sync, `["assets"]` shared between Dashboard
  and Watchlist, Watchlist save/delete invalidates assets+matches. No
  `useEffect` fetching. Sync button disables while pending in-tab; 409 from
  another tab maps to an informational `role="status"` message
  (`api.ts:135-137`, `Dashboard.tsx:148-152`). Gaps are VW-09/10/13/14/19.
- **Accessibility strengths**: `lang`, viewport (zoom not disabled),
  labelled nav with `aria-pressed`, labelled filter group, every form
  control has `<label htmlFor>`, dashboard select wrapped in `<label>`,
  alerts use `role="alert"`, placeholders are native elements everywhere,
  badges carry text (not colour-only), links are underlined, spinner is
  `aria-hidden`. Gaps are VW-16/17/18.
- **Browser pass**: (1) Desktop browser MCP retry on a temp DB seeded with
  all four priorities/statuses plus XSS probes — Dashboard loaded with no
  console errors; Active/All/Fixed/Ignored filters each showed exactly the
  expected rows; per-row **Ignore** removed a match from Active and showed
  it under Ignored, **Reopen** brought it back (invalidation works);
  Watchlist form filled and submitted (`mcpprobe` row appeared), Details
  opened the asset page (screenshot), Edit refocused the name field and
  saved version 9.9.10 (visible in the delete-confirm text), Delete showed
  the native confirm dialog and accepting it removed the row; **Sync now**
  completed in ~9 s with the report panel “0 new / 4 newly fixed / 0 failed
  assets / 9 assets synced” (screenshot). (2) Earlier headless-Chromium CDP
  pass for the mobile viewport + DOM-level XSS check (VW-18/VW-24 evidence);
  Vite proxy to the API verified end-to-end (200s) in both. I did **not**
  complete: a timed mid-flight per-row race repro (VW-09 remains code-traced;
  localhost PATCH settles too fast to hold open), and any screen-reader pass.

Repo hygiene (Area E):

- No secrets, API keys, private-key markers, or absolute home paths in
  source/README/configs (narrow grep; the only `/home/` string is the
  leak-guard assertion in a server test). `.env.example` holds only
  loopback placeholders; no real `.env` exists in the tree.
- `Cargo.lock` and `web/package-lock.json` are present; web direct versions
  are exact pins matching the lockfile (spot-checked); `cargo audit` and
  `npm audit` results in §5.
- README claims spot-checked **backed**: priority rules, worst-first
  ordering, API shapes/routes, 16 KiB/30 s limits, Host rule, 409 duplicate
  and sync semantics, atomic KEV replace + empty refusal, PEP 503 scoped
  fixed-version extraction, withdrawn-record skipping, no-unwrap claim,
  CSP-injected build output. Claims **not** backed: uniform
  `{"error":...}` errors and “never returned” sync details (VW-04),
  alias linking (VW-20), production serving story (VW-12), “committed”
  lockfile (VW-23, unverifiable without git). One harmless overstatement:
  `models.rs:292-294` doc says `list_matches` “costs one round-trip” — the
  implementation also runs one cached alias query per distinct vulnerability
  (acknowledged in `db.rs:628-634`); performance at personal scale is fine.

## 5. Command results (Part D — real output)

Run in the workspace root (Rust) and `web/` (Node) on 2026-12-09.
Toolchain: `rustc 1.100.1`, `cargo 1.100.1`, `node v24.23.0`, `npm 11.21.3`.

**`cargo fmt --check`** — exit 0, no output (clean).

**`cargo clippy --all-targets -- -D warnings`** — exit 0:
`Finished dev profile … in 0.18s` (no warnings).

**`cargo test`** — exit 0:
- core: `56 passed; 0 failed; 3 ignored` (ignored = live-network tests:
  `kev::live_fetch_kev_feed`, `osv::live_query_lodash`,
  `matcher::live_sync_lodash_is_idempotent`)
- server: `11 passed; 0 failed; 0 ignored`
- doc-tests: `0 passed`

**`cargo audit`** — exit 0 with one allowed warning:
```
Loaded 1629 security advisories … Scanning Cargo.lock for vulnerabilities (251 crate dependencies)
Crate:     chrono
Version:   0.4.45
Warning:   unmaintained
Title:     chrono is unmaintained
Date:      2026-09-14
ID:        RUSTSEC-2026-0543
Solution:  No fixed upgrade is available!
warning: 1 allowed warning found
```

**`cargo tree -d`** — exit 0. Distinct-version duplicates: `base64`
0.22.1 (sqlx) + 0.23.1 (hyper-util/reqwest), `hashbrown` 0.16.1 + 0.17.2
(indexmap), `syn` 2.0.119 + 3.0.10 (proc-macro ecosystems). The long tail is
same-version repeats caused by both workspace crates depending on sqlx/
reqwest/serde_json directly. No duplicate is flagged vulnerable by audit.

**`npx tsc --noEmit`** (in `web/`) — exit 0, no output.

**`npm run build`** — exit 0:
```
vite v8.4.2 building client environment for production...
✓ 67 modules transformed.
dist/index.html                   1.01 kB │ gzip:  0.57 kB
dist/assets/index-Cdy_-MXC.css   13.26 kB │ gzip:  3.50 kB
dist/assets/index-5z16FhNx.js   274.09 kB │ gzip: 83.44 kB
✓ built in 257ms
```

**`npm audit`** — exit 0: `found 0 vulnerabilities`.

**Untested risky behaviour** (tests pass without proving these properties):
representative stability under *membership* change (VW-02 — shuffle tests
only); completeness signalling at the OSV page limit (VW-03 — the unit test
asserts stopping, not safety); cross-origin simple-request POST to sync
(VW-01 — server tests use a helper that never sets a foreign Origin/CT);
PATCH transitions *from* Fixed (VW-05 — tests only patch a New row toward
acknowledged); Host variants beyond evil-domain/wrong-port/missing and the
`application/json ;` guard-vs-extractor split (VW-04); parser handling of
empty alias/fixed strings (VW-06 — no fixture); `sqlite::memory:` with
pool > 1 (VW-07 — every test helper pins 1 connection); sync-report error
string content (tests assert substrings like “left untouched”, not absence
of driver text); `read_body_capped` has no direct test (no mock upstream);
the entire frontend has no test runner (VW-19).

**Live probes run (temp DB on :3000, Vite on :5173, not in §5 commands):**
Host/CT variant matrices (all §4), extractor-error curls (VW-04), sync
simple-request execution (VW-01), Fixed-resurrection PATCHes (VW-05),
24-parallel-request memory-pool failure (VW-07), Vite-proxy 200,
headless-Chrome renders + XSS-probe DOM checks + console capture
(VW-09/16/18/24), temp-crate repros for VW-02/VW-06, and on retry a
desktop-browser MCP pass (`tools.browser`): filters, Ignore/Reopen PATCH
clicks, watchlist create/edit/delete via form+dialog, asset detail, and a
full UI sync (~9 s, report panel verified).

## 6. Proposed fix order (small, approvable one at a time)

Each step is independent; approve or skip individually. Steps 1–3 are the
ones I would do first.

1. **Close the sync trigger (VW-01).** Server: require JSON Content-Type on
   `POST /api/sync` too. Frontend: send `{}` body from `sync()`. Add one
   server test: sync with `text/plain` → 415, with JSON CT → 200/409 path.
2. **Pagination completeness (VW-03).** `query_osv_counted` returns `Err`
   when a token remains at `MAX_PAGES`, reusing the untouched-on-error path.
   Adjust/extend the `next_page_token` test to assert the error case.
3. **Representative state transfer (VW-02).** In `apply_scan_results`,
   carry status/`first_seen` from an intersecting existing match to a new
   representative in the same transaction. Add the composition-change test
   (PYSEC-only ack → GHSA+PYSEC) beside the shuffle test.
4. **Parser normalization (VW-06).** Drop empty aliases/fixed versions and
   `", "`-containing fixed strings in `record_to_vulnerability`; add
   fixtures. (Also absorbs the cheap length caps from VW-08 if desired —
   keep separate if you prefer one-topic steps.)
5. **PATCH-from-Fixed guard (VW-05).** Reject transitions from Fixed in
   `patch_match`; add a test patching a Fixed row.
6. **Memory-pool guard (VW-07).** Force 1 connection for `sqlite::memory:`
   in `db::connect`. One-line-class change + existing tests still green.
7. **Error contract (VW-04a).** Manual `Bytes` parsing on the three body
   endpoints so extractor failures become `{"error":...}` with the same
   statuses. **6b. Sync-report sanitization (VW-04b).** Log raw causes,
   report generic strings. Two steps; either can go alone.
8. **Frontend “All” via server (VW-10).** `?status=all` support server-side;
   delete the four-request merge. Smallest step with the best payoff in C.
9. **Per-row pending set (VW-09)** and **Watchlist pending gating (VW-15)** —
   frontend-only, each a few lines, no API change.
10. **Stale UI states (VW-13, VW-14).** Clear report on sync start/error;
    conditional empty-state wording; AssetDetail asset refetch (add
    `GET /api/assets/{id}` if you want it clean); dashboard assets-error +
    filter reset.
11. **CSP tightening + serving docs (VW-11, VW-12).** Drop `ws:`/`wss:` from
    prod policy, move meta after `<head>`, document how `dist` is served
    with the API; test `'unsafe-inline'` removal separately before
    committing to it.
12. **Accessibility + responsive bundle (VW-16, VW-17, VW-18).** High badge
    to orange-700, row `aria-label`s, `scope="col"`, loading `role=status`,
    focus-visible rings, `motion-reduce:animate-none`, sticky/hidden
    columns on mobile. CSS/class-only; verify by screenshot again.
13. **Hygiene bundle (VW-20, VW-22, VW-23, VW-24)**: Vite-proxy comment fix,
    README alias-link wording, edit-aftermath hint, `tower` →
    dev-dependencies, Node `engines`, `.gitignore` variants when git is
    initialised, favicon, chrono monitoring note. Doc/manifest-only;
    chrono itself: **no code change recommended now** (no fixed upgrade;
    sqlx depends on it regardless).

---

*Skipped / not checked: the `tools.browse` extension-relay pass (paired-
offline on retry — the desktop `tools.browser` MCP was used instead, plus
headless Chromium for the mobile viewport, each labelled where cited); any
screen-reader pass; live-network cargo tests (`--ignored`, per README they
need real feeds); CodeRabbit (no PR context exists); git history (no repository).
Risk the user should know: findings VW-01/03 would become more severe if
the bind address is ever changed off loopback (README already warns loudly
about that), and VW-02's user impact grows with watchlist size.*
