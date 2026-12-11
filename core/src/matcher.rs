//! Matching, priority, and sync orchestration (Step 6).
//!
//! Three layers, in dependency order:
//! - `compute_priority` — PURE: three facts in, one `Priority` out.
//!   No DB, no network, no clock. The whole truth table is unit tests.
//! - `apply_scan_results` — DB only: fold one asset's OSV results into
//!   `vulnerabilities` + `matches` in ONE transaction. No network
//!   code lives here, so tests drive it against an in-memory DB.
//! - `sync_all` — the only network-aware piece: refresh KEV, then per
//!   asset query OSV and hand the results to `apply_scan_results`.
//!   A failed OSV query NEVER reaches `apply_scan_results`, so a
//!   network blip can mark nothing Fixed.
//!
//! Deduplication: OSV often returns the same issue twice for one
//! package — e.g. a GHSA record and a PYSEC record whose aliases both
//! contain the same CVE. Both records describe one alert, so they are
//! grouped (transitively, over shared ids/aliases), their facts are
//! merged, and exactly ONE match is written per group. See
//! `group_duplicates` for the algorithm and why the representative
//! is chosen deterministically.

use std::collections::BTreeSet;
use std::str::FromStr;
use std::time::Duration;

use serde::Serialize;
use sqlx::{FromRow, SqlitePool};

use crate::db;
use crate::error::AppError;
use crate::kev;
use crate::models::{Asset, MatchStatus, Priority, Vulnerability};
use crate::osv;

// ---------------------------------------------------------------------
// Priority: pure function
// ---------------------------------------------------------------------

/// Decide how urgently one (merged) vulnerability needs attention.
///
/// The rule, first match wins:
/// 1. Exploited in the wild (`in_kev`)        -> `Critical`.
///    Being actively exploited outranks every severity label; we
///    patch these before anything else, full stop.
/// 2. Feed severity label is CRITICAL or HIGH  -> `High`.
///    Case-insensitive (`critical`, `High`, `high` count). MODERATE/
///    LOW labels do not promote; they fall through to the fix check.
/// 3. A fixed version exists (`has_fix`)      -> `UpdateNow`.
///    No fix available means there is nothing actionable to do today.
/// 4. Otherwise                               -> `Low`.
///
/// Missing (`None`), empty/whitespace, and unrecognized labels all
/// fall through to the next rule — an odd label from some feed must
/// degrade to fix-based priority, never panic or mis-promote. The
/// comparison is whole-string equality after trimming, so near-misses
/// like "CRITICALITY" don't count either.
///
/// Pure by design: same three facts in, same priority out, always.
/// That is what makes the truth-table test below exhaustive.
pub fn compute_priority(in_kev: bool, severity_label: Option<&str>, has_fix: bool) -> Priority {
    // Rule 1: KEV membership dominates everything.
    if in_kev {
        return Priority::Critical;
    }

    // Rule 2: a CRITICAL or HIGH label. `map_or(false, ..)` says
    // "no label -> not a promoting label" without a match/unwrap.
    // Borrow note: `severity_label` is `&str` borrowed from the
    // caller — we only inspect it, never clone.
    let is_promoting_label = severity_label.map(is_promoting_severity).unwrap_or(false);
    if is_promoting_label {
        return Priority::High;
    }

    // Rule 3: something actionable exists?
    if has_fix {
        return Priority::UpdateNow;
    }

    // Rule 4: known issue, no exploit signal, no fix. Still a match
    // (it affects this version), just not urgent.
    Priority::Low
}

/// True when a feed severity label promotes a match to `High` under
/// rule 2: `CRITICAL` or `HIGH`, case-insensitive, surrounding
/// whitespace ignored. Whole-string equality after trimming, so
/// near-misses like "CRITICALITY" or "HIGHLAND" don't count. Shared
/// by `compute_priority` and the duplicate-group label merge below
/// so the two can never drift apart on what "promoting" means.
fn is_promoting_severity(label: &str) -> bool {
    let label = label.trim();
    label.eq_ignore_ascii_case("CRITICAL") || label.eq_ignore_ascii_case("HIGH")
}

// ---------------------------------------------------------------------
// Deduplication: group records that describe the same issue
// ---------------------------------------------------------------------

/// One duplicate-group: indices (into the caller's slice) of the
/// `Vulnerability` records describing the same issue, plus every
/// id/alias any of them mentioned.
///
/// Storing INDICES instead of cloned `Vulnerability`s is the
/// borrowing-vs-cloning choice here: grouping only needs to *look* at
/// members, so `usize` indices (Copy, one word) into the borrowed
/// `&[Vulnerability]` do the job and every field stays borrowed at
/// its original address. Cloning whole records would buy nothing.
struct DuplicateGroup {
    member_indices: Vec<usize>,
    /// Every id + alias across the group, as OWNED Strings (the set
    /// must outlive the per-vulnerability iterators that produced
    /// them — hence clones of these small strings, and only these).
    ///
    /// A `BTreeSet`, deliberately not a `HashMap`/`HashSet`:
    /// iteration over a BTreeSet is in sorted order, so "the first
    /// id" is well-defined and identical on every run. A hash set's
    /// iteration order depends on random hashing — the representative
    /// could flip between syncs, orphaning the old match as Fixed
    /// and spawning a "new" one for the same issue. Deterministic
    /// order is a correctness requirement here, not a style choice,
    /// and at watchlist scale (tens of records) BTreeSet's log-time
    /// lookups cost nothing. (Where order does NOT matter — the alias
    /// cache in `db::list_matches` — we use HashMap instead.)
    ids: BTreeSet<String>,
}

/// All ids a record claims: its own id first, then its aliases, as
/// borrows (`&str`) into the record. No allocation.
fn identifiers_of(vuln: &Vulnerability) -> impl Iterator<Item = &str> {
    std::iter::once(vuln.id.as_str()).chain(vuln.aliases.iter().map(String::as_str))
}

/// Group OSV records that share any id/alias (transitively), so each
/// real-world issue ends up in exactly one group.
///
/// Algorithm — simple scan-and-merge, chosen over a cleverer
/// union-find/HashMap indexing scheme because a watchlist returns at
/// most dozens of records per asset: for each record, find every
/// existing group whose id-set intersects this record's, then
/// - none: start a new group;
/// - one: join it;
/// - several (this record bridges groups created earlier): merge
///   them all into the first, removing the others back-to-front so
///   the surviving indices never shift mid-loop.
///
/// Worst case is quadratic in records-per-asset — irrelevant at this
/// scale, and the merge case stays obvious enough to verify by eye.
fn group_duplicates(vulns: &[Vulnerability]) -> Vec<DuplicateGroup> {
    let mut groups: Vec<DuplicateGroup> = Vec::new();

    for (idx, vuln) in vulns.iter().enumerate() {
        // Owned once, reused for both the intersection test and (if
        // joining) extending the group's set.
        let my_ids: BTreeSet<String> = identifiers_of(vuln).map(str::to_string).collect();

        // Positions of groups sharing at least one identifier.
        // `g.ids.iter().any(..)` borrows each group immutably; we only
        // collect POSITIONS (Copy usize) here — mutating `groups`
        // happens below, after this borrow has ended.
        let hit_positions: Vec<usize> = groups
            .iter()
            .enumerate()
            .filter(|(_, g)| g.ids.iter().any(|id| my_ids.contains(id)))
            .map(|(pos, _)| pos)
            .collect();

        if hit_positions.is_empty() {
            groups.push(DuplicateGroup {
                member_indices: vec![idx],
                ids: my_ids,
            });
            continue;
        }

        // Merge into the first hit. Removing later positions in
        // reverse order keeps `first` valid throughout (removing an
        // element after `first` never shifts `first` itself), and
        // `groups.remove(..)` hands us ownership of the removed
        // group to move its members/ids into the survivor.
        let first = hit_positions[0];
        for &pos in hit_positions.iter().skip(1).rev() {
            let other = groups.remove(pos);
            groups[first].member_indices.extend(other.member_indices);
            groups[first].ids.extend(other.ids);
        }
        groups[first].member_indices.push(idx);
        groups[first].ids.extend(my_ids);
    }

    groups
}

/// The group's representative (VW-02, design B — sticky): the
/// SMALLEST member id that already has an ACTIVE (non-fixed) match
/// row for this asset, else the smallest member with any (fixed)
/// match row, else the smallest member id overall. The two existing
/// sets are fetched once per apply inside the transaction. Member
/// ids only — aliases are used for grouping, but an alias may have
/// no `vulnerabilities` row to attach a match to, since matches
/// carry a foreign key to `vulnerabilities.id`.
///
/// F-06: `fixed` rows are deprioritised — a bridge record merging a
/// fixed row with an acknowledged one must keep the active row as
/// representative instead of reviving the fixed one (and sweeping
/// the acknowledged row to Fixed).
///
/// Why smallest-first: `min()` over the member ids is a pure
/// function of the group's CONTENTS, not of input order, so
/// shuffling OSV's result order can never flip the representative.
///
/// Why sticky on top: group MEMBERSHIP can still change between
/// syncs — a smaller duplicate record arrives later, or a bridge
/// record merges two groups. Plain `min()` would then flip the
/// representative, marking the old match Fixed and spawning a
/// spurious "new" alert, losing its Acknowledged/Ignored status
/// and original `first_seen`. Preferring an already-matched member
/// keeps the match attached to its existing row for as long as
/// that member is still returned.
///
/// Documented limitations of stickiness:
/// - If the sticky member disappears (e.g. withdrawn upstream),
///   no member has a match row, so the representative flips to
///   the new smallest member: the old match becomes Fixed and a
///   fresh New match starts. (Test:
///   `sticky_representative_flips_when_sticky_member_disappears`.)
/// - If two members already have matches (two groups merged),
///   the smallest sticky id wins and the other match becomes
///   Fixed via the vanished sweep in the same apply. (Test:
///   `sticky_representative_picks_smallest_of_two_existing_matches`.)
///
/// Groups are only ever built starting from a real record (see
/// `group_duplicates`: a group is created with one member and only
/// ever grows), so the member list is never empty. The `unwrap_or("")`
/// fallback exists only so this production path contains no
/// panic-capable call: were the invariant ever broken by a future
/// refactor, "" would simply fail the match foreign-key check and
/// roll back that asset's transaction with a Database error instead
/// of crashing the process.
fn representative_id<'a>(
    group: &DuplicateGroup,
    vulns: &'a [Vulnerability],
    active_match_vuln_ids: &BTreeSet<String>,
    all_match_vuln_ids: &BTreeSet<String>,
) -> &'a str {
    let member_ids = group.member_indices.iter().map(|&i| vulns[i].id.as_str());
    member_ids
        .clone()
        .filter(|id| active_match_vuln_ids.contains(*id))
        .min()
        .or_else(|| {
            member_ids
                .clone()
                .filter(|id| all_match_vuln_ids.contains(*id))
                .min()
        })
        .or_else(|| member_ids.min())
        .unwrap_or("")
}

/// The group's severity label, if any member has one — borrowed
/// (`&str` into the caller's slice), never cloned.
///
/// If ANY member carries a promoting label (CRITICAL or HIGH, see
/// `is_promoting_severity`), a promoting label wins, regardless of
/// member order: picking "the first member's label" in input order
/// would let a shuffle demote a CRITICAL-labelled record behind a
/// MODERATE-labelled duplicate. (CRITICAL vs HIGH among themselves
/// doesn't matter — both map to `High`.) Otherwise the label of the
/// member with the smallest id wins — again order-independent — and
/// all remaining labels are treated identically by compute_priority
/// anyway (fall through to the fix check).
fn merged_label<'a>(group: &DuplicateGroup, vulns: &'a [Vulnerability]) -> Option<&'a str> {
    // Members sorted by id, so every choice below is deterministic
    // under input shuffling. (Borrowing: we sort INDICES by the id
    // they point at; the records themselves are never cloned/moved.)
    let mut by_id: Vec<usize> = group.member_indices.clone();
    by_id.sort_by(|&a, &b| vulns[a].id.cmp(&vulns[b].id));

    // Any promoting label (CRITICAL/HIGH) anywhere in the group?
    let promoting = by_id.iter().find_map(|&i| {
        vulns[i]
            .severity
            .as_deref()
            .filter(|l| is_promoting_severity(l))
    });
    if promoting.is_some() {
        return promoting;
    }
    // Else: smallest-id member that has any label.
    by_id.iter().find_map(|&i| vulns[i].severity.as_deref())
}

// ---------------------------------------------------------------------
// Applying one asset's scan results (DB only, one transaction)
// ---------------------------------------------------------------------

/// What one `apply_scan_results` call changed, for `SyncReport`.
/// `new_matches` counts matches INSERTED by this call plus `Fixed`
/// matches revived to `New` (both surface as fresh alerts nobody has
/// actioned yet). `newly_fixed` counts matches this call transitioned
/// to `Fixed` because they vanished from OSV's answer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ApplyOutcome {
    pub new_matches: usize,
    pub newly_fixed: usize,
}

/// R-03: whether an apply actually landed. `sync_all`'s bookkeeping
/// (`record_scan_outcome`) counts an asset as synced only on
/// `Applied` — a mid-sync deleted/edited asset reports `Skipped`
/// and must not inflate any counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApplyStatus {
    Applied(ApplyOutcome),
    Skipped,
}

/// Fold one asset's OSV results into the DB, in ONE transaction:
/// either the asset's vulnerabilities + matches all land, or (on any
/// error) none of them do — dropping `tx` without commit rolls back.
///
/// Per duplicate-group (see `group_duplicates`): every member record
/// is upserted into `vulnerabilities` (they are distinct feed rows),
/// facts are merged across the group, and ONE match is upserted for
/// the representative. The match upsert refreshes `priority` /
/// `priority_rank` but NEVER touches `status` or `first_seen` — with
/// one exception: a `Fixed` match that reappears is set back to `New`
/// (it affects this asset again, so it is news again).
///
/// After all groups: matches for this asset that no longer appear are
/// marked `Fixed` — but only from `New`/`Acknowledged`. An `Ignored`
/// match stays `Ignored` (the user dismissed it; a vanished fix
/// listing shouldn't resurrect it), and an already-`Fixed` one is
/// untouched (and uncounted). This "mark vanished" step is exactly
/// why this function must only be called with a SUCCESSFUL query
/// result: an empty successful answer legitimately fixes everything,
/// a failed query must fix nothing — `sync_all` enforces that by
/// only calling us on the `Ok` branch.
///
/// No network code here. `in_kev` is NOT taken from the passed-in
/// records (the OSV parser leaves it `false`): each member's upsert
/// recomputes it from the live `kev_cves` table and returns it, and
/// the group merges those with OR — any member in KEV makes the one
/// match Critical, and a KEV change between syncs escalates (or
/// de-escalates) priority on the next apply.
pub async fn apply_scan_results(
    pool: &SqlitePool,
    asset: &Asset,
    vulns: &[Vulnerability],
) -> Result<ApplyOutcome, AppError> {
    match apply_scan_results_checked(pool, asset, vulns).await? {
        ApplyStatus::Applied(outcome) => Ok(outcome),
        ApplyStatus::Skipped => Ok(ApplyOutcome::default()),
    }
}

async fn apply_scan_results_checked(
    pool: &SqlitePool,
    asset: &Asset,
    vulns: &[Vulnerability],
) -> Result<ApplyStatus, AppError> {
    let db_err = |e: sqlx::Error| AppError::Database(e.to_string());

    // Grouping/merging is pure computation on borrowed records — do
    // it before opening the transaction so the transaction stays as
    // short as possible (it holds the DB write lock).
    let mut groups = group_duplicates(vulns);

    let mut tx = pool.begin().await.map_err(db_err)?;

    // R-03: verify existence AND identical scan coordinates inside
    // the transaction. A mid-sync DELETE or coordinate/version PUT
    // must neither trigger an FK error nor attach the previous
    // package's matches to the edited asset. A notes-only edit
    // intentionally still applies (name/ecosystem/version match).
    let current: Option<(String, String, String)> =
        sqlx::query_as("SELECT name, ecosystem, version FROM assets WHERE id = ?")
            .bind(asset.id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
    let Some((db_name, db_eco, db_version)) = current else {
        return Ok(ApplyStatus::Skipped);
    };
    if db_name != asset.name || db_eco != asset.ecosystem.as_str() || db_version != asset.version {
        return Ok(ApplyStatus::Skipped);
    }

    // VW-02 sticky lookup: once per asset per sync, on this
    // transaction's connection, parameterized — the vuln ids that
    // already have a match row for this asset, split into active
    // (non-fixed) and all (F-06). `representative_id` keeps each
    // group's match attached to the smallest such member still
    // present (see its doc comment).
    let existing_rows: Vec<(String, String)> =
        sqlx::query_as("SELECT vuln_id, status FROM matches WHERE asset_id = ?")
            .bind(asset.id)
            .fetch_all(&mut *tx)
            .await
            .map_err(db_err)?;
    let (active_match_vuln_ids, existing_match_vuln_ids): (BTreeSet<String>, BTreeSet<String>) =
        existing_rows.into_iter().fold(
            (BTreeSet::new(), BTreeSet::new()),
            |(mut active, mut all), (vuln_id, status)| {
                if status != "fixed" {
                    active.insert(vuln_id.clone());
                }
                all.insert(vuln_id);
                (active, all)
            },
        );

    // Write groups in representative order, so even the ORDER of row
    // creation (hence match ids on a first sync) is independent of
    // OSV's result ordering. `sort_by_cached_key` computes each key
    // once; the key borrows from `vulns`, which outlives the sort.
    groups.sort_by_cached_key(|g| {
        representative_id(g, vulns, &active_match_vuln_ids, &existing_match_vuln_ids).to_string()
    });
    let mut outcome = ApplyOutcome::default();

    // Representative ids that survive this scan; any existing match
    // for this asset NOT in here has vanished (handled after loop).
    // A BTreeSet of BORROWED &str (points into `vulns`) — membership
    // test only, no clones, and log-time lookup is fine at this size.
    let mut surviving: BTreeSet<&str> = BTreeSet::new();

    for group in &groups {
        // Upsert every member on THIS transaction's connection and
        // merge the facts used for BOTH priority and display: in_kev is
        // OR-ed (any member exploited => the issue is exploited), any
        // member's fix counts, and the label merge is shared with
        // compute_priority. The merged facts are stored on the match
        // below, so the dashboard can never show "Update Now" next to
        // "No fix listed" (or a Critical row without its KEV pill) just
        // because the representative record lacked the fact.
        let rep_id = representative_id(
            group,
            vulns,
            &active_match_vuln_ids,
            &existing_match_vuln_ids,
        );
        surviving.insert(rep_id);

        let mut merged_in_kev = false;
        let mut merged_has_fix = false;
        let mut merged_fixed_versions: BTreeSet<&str> = BTreeSet::new();
        for &idx in &group.member_indices {
            let member_in_kev = db::upsert_vulnerability_on(&mut tx, &vulns[idx]).await?;
            merged_in_kev |= member_in_kev;
            merged_has_fix |= vulns[idx].has_fix();
            merged_fixed_versions.extend(vulns[idx].fixed_versions.iter().map(String::as_str));
        }

        // F-11 display merge on the representative row: the UI reads
        // aliases/CVSS from the representative's vulnerabilities row,
        // so a sibling's KEV alias or CVSS vector must land there too
        // (each member's own upsert above only wrote its own facts).
        // Member ids themselves are aliases of the same issue.
        let mut merged_aliases: BTreeSet<&str> = BTreeSet::new();
        for &idx in &group.member_indices {
            merged_aliases.extend(vulns[idx].aliases.iter().map(String::as_str));
            merged_aliases.insert(vulns[idx].id.as_str());
        }
        merged_aliases.remove(rep_id);
        for alias in merged_aliases {
            sqlx::query("INSERT OR IGNORE INTO vuln_aliases (vuln_id, alias) VALUES (?, ?)")
                .bind(rep_id)
                .bind(alias)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
        }
        // CVSS fallback: smallest-id member carrying a vector wins,
        // and only fills a representative that has none (SQL guard).
        // R-04: one pass over the group's own indices — smallest
        // member id (then index, for duplicate ids) carrying a
        // non-empty vector wins. No allocation, no scan of `vulns`.
        let merged_cvss: Option<String> = group
            .member_indices
            .iter()
            .filter_map(|&idx| {
                let v = &vulns[idx];
                v.cvss_vector
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(|s| (v.id.as_str(), idx, s))
            })
            .min_by_key(|&(id, idx, _)| (id, idx))
            .map(|(_, _, s)| s.to_string());
        if let Some(cvss) = merged_cvss {
            sqlx::query(
                "UPDATE vulnerabilities SET cvss_vector = ?
                 WHERE id = ? AND (cvss_vector IS NULL OR cvss_vector = '')",
            )
            .bind(&cvss)
            .bind(rep_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }

        let label = merged_label(group, vulns);
        let priority = compute_priority(merged_in_kev, label, merged_has_fix);

        // Know the prior state BEFORE upserting, to count outcomes:
        // absent => insert counts as new; Fixed => revival counts as
        // new; New/Acknowledged/Ignored => no count (status preserved
        // by the upsert below). Same transaction, so no race.
        let prior_status: Option<String> =
            sqlx::query_scalar("SELECT status FROM matches WHERE asset_id = ? AND vuln_id = ?")
                .bind(asset.id)
                .bind(rep_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
        let prior = prior_status
            .as_deref()
            .map(MatchStatus::from_str)
            .transpose()
            .map_err(|e| AppError::Database(format!("stored match status is invalid: {e}")))?;
        if matches!(prior, None | Some(MatchStatus::Fixed)) {
            outcome.new_matches += 1;
        }

        // The match upsert. On insert: status defaults to 'new',
        // first_seen to now (schema defaults — we don't set them).
        // On conflict: priority/rank AND the merged display facts
        // refresh from the new scan; status is preserved verbatim
        // EXCEPT Fixed -> New (the CASE), and first_seen is never
        // mentioned, so the original sighting time survives every
        // re-sync.
        sqlx::query(
            "INSERT INTO matches
                 (asset_id, vuln_id, priority, priority_rank,
                  in_kev, severity, fixed_versions)
             VALUES (?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(asset_id, vuln_id) DO UPDATE SET
                 priority = excluded.priority,
                 priority_rank = excluded.priority_rank,
                 in_kev = excluded.in_kev,
                 severity = excluded.severity,
                 fixed_versions = excluded.fixed_versions,
                 status = CASE WHEN matches.status = 'fixed'
                               THEN 'new' ELSE matches.status END",
        )
        .bind(asset.id)
        .bind(rep_id)
        .bind(priority.as_str())
        .bind(priority.rank())
        .bind(if merged_in_kev { 1 } else { 0 })
        .bind(label)
        .bind(
            merged_fixed_versions
                .iter()
                .copied()
                .collect::<Vec<_>>()
                .join(", "),
        )
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    }

    // Mark vanished matches Fixed (New/Acknowledged only). Fetch this
    // asset's matches (id order = deterministic), skip survivors, and
    // update row-by-row: the surviving set is variable-length, so a
    // generated NOT IN (...) would need dynamic SQL; at watchlist
    // scale the loop is simpler, and `rows_affected` (1 per update,
    // guarded by the status IN (...) in the WHERE) is the count.
    // The status guard is repeated in SQL even though we read it
    // here — belt and braces inside one transaction can't race, but
    // the guard keeps the invariant in the statement itself.
    #[derive(Debug, FromRow)]
    struct ExistingMatch {
        id: i64,
        vuln_id: String,
        status: String,
    }
    let existing: Vec<ExistingMatch> =
        sqlx::query_as("SELECT id, vuln_id, status FROM matches WHERE asset_id = ? ORDER BY id")
            .bind(asset.id)
            .fetch_all(&mut *tx)
            .await
            .map_err(db_err)?;

    for existing_match in &existing {
        if surviving.contains(existing_match.vuln_id.as_str()) {
            continue;
        }
        let status = MatchStatus::from_str(&existing_match.status)
            .map_err(|e| AppError::Database(format!("stored match status is invalid: {e}")))?;
        // Ignored is a deliberate user decision: never auto-fixed.
        // Fixed already: nothing to do (and not counted as newly).
        if !matches!(status, MatchStatus::New | MatchStatus::Acknowledged) {
            continue;
        }
        let updated = sqlx::query(
            "UPDATE matches SET status = 'fixed'
             WHERE id = ? AND status IN ('new', 'acknowledged')",
        )
        .bind(existing_match.id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        outcome.newly_fixed += updated.rows_affected() as usize;
    }

    tx.commit().await.map_err(db_err)?;
    Ok(ApplyStatus::Applied(outcome))
}

// ---------------------------------------------------------------------
// Sync orchestration (network lives here, and only here)
// ---------------------------------------------------------------------

/// Pause between per-asset OSV queries. Sequential sync is already
/// gentle; this keeps a long watchlist from hammering the free API
/// in a tight loop. 200ms × tens of assets is a few seconds total.
const SYNC_DELAY: Duration = Duration::from_millis(200);

/// Outcome of one `sync_all` run, returned as data (not `Result`):
/// partial failure is the NORMAL case here — one asset's query can
/// fail while the rest succeed — so failures are fields, not an
/// early abort. Serialized by Step 8 as the sync endpoint's JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SyncReport {
    pub assets_ok: usize,
    pub assets_failed: usize,
    pub new_matches: usize,
    pub newly_fixed: usize,
    /// OSV records dropped during parsing (withdrawn/id-less),
    /// summed over all assets queried this run.
    pub skipped_records: usize,
    /// KEV refresh failed and the previous catalog was kept.
    pub kev_warning: Option<String>,
    /// One human-readable entry per failed asset/step.
    pub errors: Vec<String>,
}

/// Refresh the KEV catalog from CISA: download, parse, replace.
/// On ANY failure (download, parse, empty catalog, DB) returns Err
/// and — because `replace_kev_cves` is transactional and refuses
/// empty lists — the previously stored catalog is guaranteed
/// untouched.
async fn refresh_kev(pool: &SqlitePool, client: &reqwest::Client) -> Result<usize, AppError> {
    // The sync's shared client is reused for KEV too: one client (and
    // its connection pool / TLS setup) serves every external feed.
    let bytes = kev::fetch_kev_bytes(client).await?;
    let catalog = kev::parse_kev(&bytes)?;
    db::replace_kev_cves(pool, &catalog.cve_ids).await
}

/// Sync everything: KEV first, then every asset sequentially.
///
/// Order matters: KEV is refreshed BEFORE any OSV apply, so every
/// priority computed this run uses the newest exploited-CVE list
/// (a CVE that entered KEV today escalates to Critical today). If
/// the KEV refresh fails, the old catalog stays, a warning is
/// recorded in the report, and sync continues with it — stale KEV
/// beats no sync at all.
///
/// Per asset, sequentially (never parallel: polite on the free API,
/// deterministic, and one failed asset can't affect another's
/// transaction): sleep briefly, query OSV, and ONLY on success call
/// `apply_scan_results`. A failed query leaves that asset's existing
/// matches completely untouched — nothing is marked Fixed because
/// apply is never reached — records the error, and the loop moves on.
pub async fn sync_all(pool: &SqlitePool, client: &reqwest::Client) -> SyncReport {
    // --- KEV first -------------------------------------------------
    // `report` is built with a struct-update literal: `kev_warning`
    // is the one real value, every counter defaults to zero via
    // `..Default::default()` — the `..` pattern fills the REST of
    // the fields, so no counter can be forgotten at zero. On KEV
    // failure the warning is recorded and sync carries on with the
    // previous catalog (which replace_kev_cves preserved).
    // VW-04: raw error text goes to tracing (server-side logs) only; the
    // report handed to clients carries a generic warning with no
    // driver/network details.
    let kev_warning = match refresh_kev(pool, client).await {
        Ok(_) => None,
        Err(e) => {
            tracing::error!(error = %e, "KEV refresh failed; keeping previous catalog");
            Some("KEV refresh failed, keeping previous catalog".to_string())
        }
    };
    let mut report = SyncReport {
        kev_warning,
        ..Default::default()
    };

    // --- Assets ----------------------------------------------------
    let assets = match db::list_assets(pool).await {
        Ok(assets) => assets,
        Err(e) => {
            tracing::error!(error = %e, "listing assets failed; nothing synced");
            report
                .errors
                .push("listing assets failed; nothing synced".to_string());
            return report;
        }
    };

    // R-03: re-read each snapshotted asset just before its turn, so a
    // mid-sync DELETE skips the OSV query entirely and a mid-sync PUT
    // is queried with the NEW coordinates (the checked apply below
    // catches edits that land during the HTTP call itself).
    let mut need_delay = false;
    for asset in &assets {
        let current = match db::get_asset(pool, asset.id).await {
            Ok(current) => current,
            Err(AppError::NotFound(_)) => continue,
            Err(e) => {
                tracing::error!(error = %e, asset_id = asset.id, "re-reading asset mid-sync failed");
                report.assets_failed += 1;
                report.errors.push(format!(
                    "asset {} ({} {} {}): reading current asset failed, matches left untouched",
                    asset.id,
                    asset.name,
                    asset.ecosystem.as_str(),
                    asset.version
                ));
                continue;
            }
        };

        // Polite pause BETWEEN queries only: sleeping before the first
        // query would just delay the sync, and after the last wastes
        // 200ms before the report returns.
        if need_delay {
            tokio::time::sleep(SYNC_DELAY).await;
        }
        need_delay = true;

        // The network call is ALL that happens inline here: its
        // Result (success OR failure) is handed to
        // `record_scan_outcome`, which owns every consequence.
        // `&mut report` is reborrowed for this one call and released
        // when it returns, so the next asset can take it again.
        let outcome =
            osv::query_osv_counted(client, &current.name, current.ecosystem, &current.version)
                .await;
        record_scan_outcome(pool, &current, outcome, &mut report).await;
    }

    // Drop advisories no match references any more (e.g. after an asset
    // was deleted). Best effort: a cleanup failure is logged, never
    // reported as a sync failure.
    match db::delete_orphan_vulnerabilities(pool).await {
        Ok(0) => {}
        Ok(removed) => tracing::info!(removed, "removed orphan vulnerabilities"),
        Err(e) => tracing::error!(error = %e, "orphan vulnerability cleanup failed"),
    }

    report
}

/// Record one asset's OSV query outcome in the report — and, on
/// success only, apply it to the DB. Extracted from `sync_all` so
/// the Ok/Err handling is testable OFFLINE: `sync_all` performs the
/// network query and passes the resulting `Result` in; tests build
/// `Ok(...)`/`Err(...)` values by hand and call this directly, no
/// server involved.
///
/// - `Err(e)` (query failed): increments `assets_failed`, records
///   the error, and returns WITHOUT touching the database at all —
///   no `apply_scan_results`, so nothing can be marked Fixed. The
///   asset's existing matches stay exactly as they were. Returning
///   normally (rather than aborting) is what lets `sync_all`'s loop
///   simply move on to the next asset.
/// - `Ok(query)`: adds the skipped-record count, then applies. An
///   apply failure counts failed too (its transaction rolled back,
///   so matches are likewise untouched).
async fn record_scan_outcome(
    pool: &SqlitePool,
    asset: &Asset,
    outcome: Result<osv::OsvQueryResult, AppError>,
    report: &mut SyncReport,
) {
    let query = match outcome {
        Ok(query) => query,
        Err(e) => {
            // VW-04: raw cause to tracing only; generic message (with the
            // caller's own asset id/name/version) into the report.
            tracing::error!(error = %e, asset_id = asset.id, asset_name = %asset.name, "OSV query failed; matches left untouched");
            report.assets_failed += 1;
            report.errors.push(format!(
                "asset {} ({} {} {}): OSV query failed, matches left untouched",
                asset.id,
                asset.name,
                asset.ecosystem.as_str(),
                asset.version
            ));
            return;
        }
    };

    // R-03: counters move ONLY on Applied — a Skipped apply (asset
    // deleted/edited mid-sync) is neither ok nor failed and adds no
    // skipped-records from a query whose results were discarded.
    match apply_scan_results_checked(pool, asset, &query.vulnerabilities).await {
        Ok(ApplyStatus::Applied(outcome)) => {
            report.skipped_records += query.skipped_records;
            report.assets_ok += 1;
            report.new_matches += outcome.new_matches;
            report.newly_fixed += outcome.newly_fixed;
        }
        Ok(ApplyStatus::Skipped) => {}
        Err(e) => {
            tracing::error!(error = %e, asset_id = asset.id, asset_name = %asset.name, "applying OSV results failed");
            report.assets_failed += 1;
            report.errors.push(format!(
                "asset {} ({} {} {}): applying OSV results failed",
                asset.id,
                asset.name,
                asset.ecosystem.as_str(),
                asset.version
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Ecosystem, MatchDetail, NewAsset};

    // ---- helpers ---------------------------------------------------

    async fn test_pool() -> SqlitePool {
        // 1 connection, like the db tests: an in-memory DB exists per
        // connection, and the single-transaction apply must not try
        // to grab a second one anyway.
        let pool = db::connect("sqlite::memory:", 1)
            .await
            .expect("connect test db");
        db::migrate(&pool).await.expect("run migrations");
        pool
    }

    async fn create(pool: &SqlitePool, name: &str) -> Asset {
        db::create_asset(
            pool,
            &NewAsset {
                name: name.to_string(),
                ecosystem: Ecosystem::PyPI,
                version: "1.0.0".to_string(),
                notes: String::new(),
            },
        )
        .await
        .expect("create asset")
    }

    /// Test record builder. `in_kev` is always false here on purpose:
    /// like the OSV parser, inputs claim nothing about KEV — the DB
    /// recomputes it during apply, and the KEV tests rely on that.
    fn vuln(id: &str, aliases: &[&str], severity: Option<&str>, fixed: &[&str]) -> Vulnerability {
        Vulnerability {
            id: id.to_string(),
            summary: format!("summary for {id}"),
            published: None,
            modified: None,
            severity: severity.map(str::to_string),
            cvss_vector: None,
            in_kev: false,
            fixed_versions: fixed.iter().map(|s| s.to_string()).collect(),
            source: "osv".to_string(),
            aliases: aliases.iter().map(|s| s.to_string()).collect(),
        }
    }

    async fn matches_of(pool: &SqlitePool, asset_id: i64) -> Vec<MatchDetail> {
        db::list_matches(pool, Some(asset_id), db::MatchStatusFilter::All)
            .await
            .expect("list matches")
    }

    async fn only_match(pool: &SqlitePool, asset_id: i64) -> MatchDetail {
        let all = matches_of(pool, asset_id).await;
        assert_eq!(all.len(), 1, "expected exactly one match, got {all:?}");
        all.into_iter().next().expect("len checked above")
    }

    fn by_vuln_id<'a>(details: &'a [MatchDetail], vuln_id: &str) -> &'a MatchDetail {
        details
            .iter()
            .find(|d| d.vuln_id == vuln_id)
            .unwrap_or_else(|| panic!("no match for {vuln_id} in {details:?}"))
    }

    // ---- compute_priority truth table ------------------------------

    #[test]
    fn compute_priority_full_truth_table() {
        // (in_kev, severity_label, has_fix, expected)
        let cases: Vec<(bool, Option<&str>, bool, Priority)> = vec![
            // Rule 1: KEV beats everything, whatever the label/fix say.
            (true, Some("CRITICAL"), true, Priority::Critical),
            (true, Some("CRITICAL"), false, Priority::Critical),
            (true, Some("critical"), false, Priority::Critical),
            (true, Some("LOW"), true, Priority::Critical),
            (true, None, false, Priority::Critical),
            (true, Some(""), false, Priority::Critical),
            (true, Some("nonsense"), true, Priority::Critical),
            // Rule 2: CRITICAL or HIGH label (any case, padded) ->
            // High, with or without a fix. KEV (rule 1) still wins
            // over both — see the (true, Some("CRITICAL"), ..) rows.
            (false, Some("CRITICAL"), true, Priority::High),
            (false, Some("CRITICAL"), false, Priority::High),
            (false, Some("critical"), false, Priority::High),
            (false, Some("Critical"), true, Priority::High),
            (false, Some("cRiTiCaL"), false, Priority::High),
            (false, Some("  CRITICAL  "), false, Priority::High),
            (false, Some("HIGH"), true, Priority::High),
            (false, Some("HIGH"), false, Priority::High),
            (false, Some("high"), true, Priority::High),
            (false, Some("High"), false, Priority::High),
            (false, Some("  high  "), false, Priority::High),
            // NOT rule 2: MODERATE/LOW labels fall through to the
            // fix check.
            (false, Some("MODERATE"), true, Priority::UpdateNow),
            (false, Some("MODERATE"), false, Priority::Low),
            (false, Some("LOW"), true, Priority::UpdateNow),
            (false, Some("LOW"), false, Priority::Low),
            // Odd labels: empty, whitespace, unknown, near-miss —
            // all fall through, never promoting, never panicking.
            (false, Some(""), true, Priority::UpdateNow),
            (false, Some(""), false, Priority::Low),
            (false, Some("   "), true, Priority::UpdateNow),
            (false, Some("   "), false, Priority::Low),
            (false, Some("unknown"), true, Priority::UpdateNow),
            (false, Some("unknown"), false, Priority::Low),
            (false, Some("CRITICALITY"), false, Priority::Low),
            (false, Some("HIGHLAND"), false, Priority::Low),
            (false, Some("critica"), true, Priority::UpdateNow),
            // Rule 3/4: no label at all.
            (false, None, true, Priority::UpdateNow),
            (false, None, false, Priority::Low),
        ];
        for (in_kev, label, has_fix, expected) in cases {
            assert_eq!(
                compute_priority(in_kev, label, has_fix),
                expected,
                "in_kev={in_kev} label={label:?} has_fix={has_fix}"
            );
        }
    }

    // ---- grouping (pure) -------------------------------------------

    #[test]
    fn grouping_merges_transitively_and_through_a_bridge_record() {
        // Chain: a-b share CVE-1, b-c share CVE-2 => one group even
        // though a and c share nothing directly.
        let a = vuln("GHSA-a", &["CVE-1"], None, &[]);
        let b = vuln("GHSA-b", &["CVE-1", "CVE-2"], None, &[]);
        let c = vuln("PYSEC-c", &["CVE-2"], None, &[]);
        let groups = group_duplicates(&[a, b, c]);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].member_indices.len(), 3);

        // Bridge: x and y land in SEPARATE groups first; a later
        // record sharing an alias with each must merge all three —
        // this exercises the remove-and-merge path (the fiddly one).
        let x = vuln("GHSA-x", &["ALIAS-X"], None, &[]);
        let y = vuln("GHSA-y", &["ALIAS-Y"], None, &[]);
        let bridge = vuln("PYSEC-z", &["ALIAS-X", "ALIAS-Y"], None, &[]);
        let groups = group_duplicates(&[x, y, bridge]);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].member_indices.len(), 3);
    }

    #[test]
    fn representative_is_stable_when_input_order_shuffles() {
        let ghsa = vuln("GHSA-aaaa", &["CVE-2026-1111"], Some("CRITICAL"), &[]);
        let pysec = vuln("PYSEC-2026-222", &["CVE-2026-1111"], None, &["1.0.1"]);
        let forward = vec![ghsa.clone(), pysec.clone()];
        let shuffled = vec![pysec, ghsa];

        let fwd_groups = group_duplicates(&forward);
        let shf_groups = group_duplicates(&shuffled);
        assert_eq!(fwd_groups.len(), 1);
        assert_eq!(shf_groups.len(), 1);
        // Smallest member id ("GHSA-..." < "PYSEC-..."), either order.
        // No existing matches yet (VW-02 sticky set empty): plain min().
        let no_existing: BTreeSet<String> = BTreeSet::new();
        assert_eq!(
            representative_id(&fwd_groups[0], &forward, &no_existing, &no_existing),
            "GHSA-aaaa"
        );
        assert_eq!(
            representative_id(&shf_groups[0], &shuffled, &no_existing, &no_existing),
            "GHSA-aaaa"
        );
        // Merged label is also order-independent: the CRITICAL label
        // from the GHSA member wins in both orders.
        assert_eq!(
            merged_label(&fwd_groups[0], &forward).map(|s| s.to_ascii_uppercase()),
            Some("CRITICAL".to_string())
        );
        assert_eq!(
            merged_label(&shf_groups[0], &shuffled).map(|s| s.to_ascii_uppercase()),
            Some("CRITICAL".to_string())
        );
    }

    // ---- apply_scan_results (in-memory DB) -------------------------

    #[tokio::test]
    async fn ghsa_pysec_duplicate_pair_collapses_to_one_merged_match() {
        let pool = test_pool().await;
        let asset = create(&pool, "zope.interface").await;

        // Same issue, two feed records: GHSA has the CRITICAL label
        // but no fix; PYSEC has a fix but no label. Merged facts
        // (CRITICAL label + has fix) => High, on ONE match whose
        // vuln_id is the smaller member id.
        let ghsa = vuln("GHSA-aaaa", &["CVE-2026-1111"], Some("CRITICAL"), &[]);
        let pysec = vuln("PYSEC-2026-222", &["CVE-2026-1111"], None, &["1.0.1"]);

        let outcome = apply_scan_results(&pool, &asset, &[ghsa, pysec])
            .await
            .expect("apply");
        assert_eq!(outcome.new_matches, 1);
        assert_eq!(outcome.newly_fixed, 0);

        let detail = only_match(&pool, asset.id).await;
        assert_eq!(detail.vuln_id, "GHSA-aaaa");
        assert_eq!(detail.priority, Priority::High);
        assert_eq!(detail.status, MatchStatus::New);
        // Both feed records are still stored as vulnerabilities —
        // only the MATCH is deduplicated.
        assert!(db::get_vulnerability(&pool, "PYSEC-2026-222")
            .await
            .expect("get pysec")
            .is_some());
    }

    #[tokio::test]
    async fn merged_facts_are_stored_on_the_match_for_display() {
        // The representative (smallest id) carries none of the actionable
        // facts; its duplicate does. Priority already used the merged facts,
        // but the dashboard used to render only the representative record:
        // "Update Now" next to "No fix listed", and no KEV pill on a
        // Critical row. The match must store the merged facts.
        let pool = test_pool().await;
        let asset = create(&pool, "requests").await;
        db::replace_kev_cves(&pool, &["CVE-2".to_string()])
            .await
            .expect("seed kev");

        let rep = vuln("GHSA-aaaa", &["SHARED", "CVE-1"], None, &[]);
        let sibling = vuln(
            "PYSEC-2026-222",
            &["SHARED", "CVE-2"],
            Some("HIGH"),
            &["1.0.1"],
        );
        let outcome = apply_scan_results(&pool, &asset, &[rep, sibling])
            .await
            .expect("apply");
        assert_eq!(outcome.new_matches, 1);

        let detail = only_match(&pool, asset.id).await;
        assert_eq!(detail.vuln_id, "GHSA-aaaa"); // representative unchanged
        assert_eq!(detail.priority, Priority::Critical); // KEV via the sibling
        assert!(detail.vulnerability.in_kev);
        assert_eq!(detail.vulnerability.severity.as_deref(), Some("HIGH"));
        assert_eq!(
            detail.vulnerability.fixed_versions,
            vec!["1.0.1".to_string()]
        );
        assert!(detail.vulnerability.has_fix());

        // Re-sync refreshes the stored merged facts on conflict too.
        let rep = vuln("GHSA-aaaa", &["SHARED", "CVE-1"], None, &[]);
        let sibling = vuln(
            "PYSEC-2026-222",
            &["SHARED", "CVE-2"],
            Some("MODERATE"),
            &["1.0.2"],
        );
        apply_scan_results(&pool, &asset, &[rep, sibling])
            .await
            .expect("apply 2");
        let detail = only_match(&pool, asset.id).await;
        assert_eq!(detail.vulnerability.severity.as_deref(), Some("MODERATE"));
        assert_eq!(
            detail.vulnerability.fixed_versions,
            vec!["1.0.2".to_string()]
        );
        assert!(detail.vulnerability.in_kev);
    }

    #[tokio::test]
    async fn resync_preserves_acknowledged_status_and_first_seen() {
        let pool = test_pool().await;
        let asset = create(&pool, "requests").await;
        let v = vuln("GHSA-a", &[], Some("HIGH"), &["2.32.1"]);

        apply_scan_results(&pool, &asset, std::slice::from_ref(&v))
            .await
            .expect("apply 1");
        let first = only_match(&pool, asset.id).await;
        assert_eq!(first.priority, Priority::High); // HIGH label promotes (rule 2)

        let acked = db::update_match_status(&pool, first.id, MatchStatus::Acknowledged)
            .await
            .expect("acknowledge");
        assert_eq!(acked.status, MatchStatus::Acknowledged);

        // Same scan again: priority refreshes, but status and
        // first_seen are untouchable, and nothing counts as new.
        let outcome = apply_scan_results(&pool, &asset, std::slice::from_ref(&v))
            .await
            .expect("apply 2");
        assert_eq!(outcome.new_matches, 0);
        let again = only_match(&pool, asset.id).await;
        assert_eq!(again.status, MatchStatus::Acknowledged);
        assert_eq!(again.first_seen, first.first_seen);
        assert_eq!(again.priority, Priority::High);
    }

    #[tokio::test]
    async fn vanished_new_and_acknowledged_matches_become_fixed() {
        let pool = test_pool().await;
        let asset = create(&pool, "requests").await;
        let keep = vuln("GHSA-keep", &[], None, &["1.1"]);
        let vanish_new = vuln("GHSA-vanish-new", &[], None, &["1.1"]);
        let vanish_ack = vuln("GHSA-vanish-ack", &[], None, &["1.1"]);

        apply_scan_results(
            &pool,
            &asset,
            &[keep.clone(), vanish_new, vanish_ack.clone()],
        )
        .await
        .expect("apply 1");
        let ack_id = by_vuln_id(&matches_of(&pool, asset.id).await, "GHSA-vanish-ack").id;
        db::update_match_status(&pool, ack_id, MatchStatus::Acknowledged)
            .await
            .expect("acknowledge");

        // Next successful scan no longer lists the two vanished ones.
        let outcome = apply_scan_results(&pool, &asset, &[keep])
            .await
            .expect("apply 2");
        assert_eq!(outcome.newly_fixed, 2);
        assert_eq!(outcome.new_matches, 0);

        let all = matches_of(&pool, asset.id).await;
        assert_eq!(by_vuln_id(&all, "GHSA-keep").status, MatchStatus::New);
        assert_eq!(
            by_vuln_id(&all, "GHSA-vanish-new").status,
            MatchStatus::Fixed
        );
        assert_eq!(
            by_vuln_id(&all, "GHSA-vanish-ack").status,
            MatchStatus::Fixed
        );
    }

    #[tokio::test]
    async fn ignored_match_stays_ignored_when_it_vanishes() {
        let pool = test_pool().await;
        let asset = create(&pool, "requests").await;
        let v = vuln("GHSA-a", &[], None, &["1.1"]);

        apply_scan_results(&pool, &asset, std::slice::from_ref(&v))
            .await
            .expect("apply 1");
        let m = only_match(&pool, asset.id).await;
        db::update_match_status(&pool, m.id, MatchStatus::Ignored)
            .await
            .expect("ignore");

        // A clean (empty) successful scan: the Ignored match must
        // NOT be auto-fixed, and must not count as newly fixed.
        let outcome = apply_scan_results(&pool, &asset, &[])
            .await
            .expect("apply empty");
        assert_eq!(outcome.newly_fixed, 0);
        assert_eq!(
            only_match(&pool, asset.id).await.status,
            MatchStatus::Ignored
        );
    }

    // ---- record_scan_outcome (the per-asset Ok/Err handling) ----
    // These feed hand-built Results into the exact function sync_all
    // calls after its network query, so no network is involved.

    #[tokio::test]
    async fn err_outcome_leaves_new_and_acknowledged_matches_untouched() {
        let pool = test_pool().await;
        let asset = create(&pool, "requests").await;
        let new_v = vuln("GHSA-new", &[], Some("CRITICAL"), &[]);
        let ack_v = vuln("GHSA-ack", &[], None, &["1.1"]);
        apply_scan_results(&pool, &asset, &[new_v, ack_v])
            .await
            .expect("apply 1");
        let ack_id = by_vuln_id(&matches_of(&pool, asset.id).await, "GHSA-ack").id;
        db::update_match_status(&pool, ack_id, MatchStatus::Acknowledged)
            .await
            .expect("acknowledge");
        let before = matches_of(&pool, asset.id).await;

        // A failed OSV query for this asset:
        let mut report = SyncReport::default();
        record_scan_outcome(
            &pool,
            &asset,
            Err(AppError::Network("simulated OSV failure".to_string())),
            &mut report,
        )
        .await;

        assert_eq!(report.assets_failed, 1);
        assert_eq!(report.assets_ok, 0);
        assert_eq!(report.errors.len(), 1);
        assert!(report.errors[0].contains("requests"), "{report:?}");
        assert!(report.errors[0].contains("left untouched"), "{report:?}");

        // Byte-for-byte the same matches: the New one NOT marked
        // Fixed, the Acknowledged one still Acknowledged.
        let after = matches_of(&pool, asset.id).await;
        assert_eq!(after, before);
        assert_eq!(by_vuln_id(&after, "GHSA-new").status, MatchStatus::New);
        assert_eq!(
            by_vuln_id(&after, "GHSA-ack").status,
            MatchStatus::Acknowledged
        );
    }

    #[tokio::test]
    async fn truncated_pagination_error_leaves_matches_untouched() {
        // VW-03: when OSV pagination hits the page limit with a token
        // remaining, query_osv_counted must surface Err (via
        // advance_pagination), and record_scan_outcome must then leave
        // every existing match untouched — nothing marked Fixed.
        let pool = test_pool().await;
        let asset = create(&pool, "requests").await;
        let keep = vuln("GHSA-keep", &[], Some("CRITICAL"), &[]);
        let ack = vuln("GHSA-ack", &[], None, &["1.1"]);
        apply_scan_results(&pool, &asset, &[keep, ack])
            .await
            .expect("apply 1");
        let ack_id = by_vuln_id(&matches_of(&pool, asset.id).await, "GHSA-ack").id;
        db::update_match_status(&pool, ack_id, MatchStatus::Acknowledged)
            .await
            .expect("acknowledge");
        let before = matches_of(&pool, asset.id).await;

        // 10 == osv::MAX_PAGES (private there): a token remains at the limit.
        let outcome = match osv::advance_pagination(10, Some("tok".to_string())) {
            Err(e) => Err(e),
            other => panic!("expected pagination Err, got {other:?}"),
        };
        let mut report = SyncReport::default();
        record_scan_outcome(&pool, &asset, outcome, &mut report).await;

        assert_eq!(report.assets_failed, 1);
        assert_eq!(report.assets_ok, 0);
        assert!(report.errors[0].contains("OSV query failed"), "{report:?}");
        // VW-04: the report carries generic messages only — the raw
        // pagination/network text belongs in server logs, not the JSON.
        assert!(!report.errors[0].contains("pagination"), "{report:?}");
        let after = matches_of(&pool, asset.id).await;
        assert_eq!(after, before);
        assert!(
            after.iter().all(|d| d.status != MatchStatus::Fixed),
            "truncated scan must not mark anything Fixed: {after:?}"
        );
    }

    #[tokio::test]
    async fn forced_failure_report_contains_no_raw_driver_text() {
        // VW-04(b): whatever raw sqlx/reqwest text the underlying error
        // carries, SyncReport.errors must contain only the generic
        // per-asset message (asset id/name are fine to keep). The raw
        // text is for server-side tracing logs only.
        let pool = test_pool().await;
        let asset = create(&pool, "requests").await;
        let raw = AppError::Database(
            "error returned from database: sqlx exploded while reqwest slept".to_string(),
        );
        let mut report = SyncReport::default();
        record_scan_outcome(&pool, &asset, Err(raw), &mut report).await;

        assert_eq!(report.assets_failed, 1);
        assert_eq!(report.errors.len(), 1);
        let joined = report.errors.join(" ");
        for forbidden in ["sqlx", "reqwest", "database error:", "exploded"] {
            assert!(
                !joined.contains(forbidden),
                "report leaked {forbidden:?}: {joined}"
            );
        }
        assert!(joined.contains("left untouched"), "{joined}");
        assert!(joined.contains("requests"), "{joined}");
    }

    #[tokio::test]
    async fn ok_outcome_applies_results_and_updates_report() {
        let pool = test_pool().await;
        let asset = create(&pool, "requests").await;

        let mut report = SyncReport::default();
        record_scan_outcome(
            &pool,
            &asset,
            Ok(osv::OsvQueryResult {
                vulnerabilities: vec![vuln("GHSA-a", &[], Some("CRITICAL"), &[])],
                skipped_records: 2,
            }),
            &mut report,
        )
        .await;

        assert_eq!(report.assets_ok, 1);
        assert_eq!(report.assets_failed, 0);
        assert_eq!(report.new_matches, 1);
        assert_eq!(report.skipped_records, 2);
        assert!(report.errors.is_empty());
        let detail = only_match(&pool, asset.id).await;
        assert_eq!(detail.priority, Priority::High);
        assert_eq!(detail.status, MatchStatus::New);
    }

    #[tokio::test]
    async fn one_failed_asset_does_not_stop_the_next() {
        // sync_all's loop is: query -> record_scan_outcome -> next
        // asset (record_scan_outcome returns normally on Err, it
        // never aborts the sync). This mirrors that loop with one
        // Err then one Ok, and checks both were processed.
        let pool = test_pool().await;
        let failing = create(&pool, "flask").await;
        let succeeding = create(&pool, "django").await;

        let mut report = SyncReport::default();
        record_scan_outcome(
            &pool,
            &failing,
            Err(AppError::Network("simulated OSV failure".to_string())),
            &mut report,
        )
        .await;
        record_scan_outcome(
            &pool,
            &succeeding,
            Ok(osv::OsvQueryResult {
                vulnerabilities: vec![vuln("GHSA-b", &[], None, &["4.2"])],
                skipped_records: 0,
            }),
            &mut report,
        )
        .await;

        assert_eq!(report.assets_failed, 1);
        assert_eq!(report.assets_ok, 1);
        assert_eq!(report.errors.len(), 1);
        // The failed asset gained no matches (DB untouched)...
        assert!(matches_of(&pool, failing.id).await.is_empty());
        // ...and the next asset was processed normally.
        let detail = only_match(&pool, succeeding.id).await;
        assert_eq!(detail.asset.name, "django");
    }

    #[tokio::test]
    async fn reappearing_fixed_match_becomes_new_again() {
        let pool = test_pool().await;
        let asset = create(&pool, "requests").await;
        let v = vuln("GHSA-a", &[], None, &["1.1"]);

        apply_scan_results(&pool, &asset, std::slice::from_ref(&v))
            .await
            .expect("apply 1");
        let first = only_match(&pool, asset.id).await;

        // Vanishes (fixed upstream / withdrawn): Fixed.
        apply_scan_results(&pool, &asset, &[])
            .await
            .expect("apply empty");
        assert_eq!(only_match(&pool, asset.id).await.status, MatchStatus::Fixed);

        // Reappears: back to New and counted as a new match, while
        // first_seen still remembers the ORIGINAL sighting (the
        // upsert never rewrites it).
        let outcome = apply_scan_results(&pool, &asset, std::slice::from_ref(&v))
            .await
            .expect("apply 3");
        assert_eq!(outcome.new_matches, 1);
        let revived = only_match(&pool, asset.id).await;
        assert_eq!(revived.status, MatchStatus::New);
        assert_eq!(revived.first_seen, first.first_seen);
    }

    #[tokio::test]
    async fn kev_change_between_syncs_escalates_priority() {
        let pool = test_pool().await;
        let asset = create(&pool, "requests").await;
        // Same record both syncs; its `in_kev` input field stays
        // false throughout — escalation must come from the DB-side
        // KEV recomputation during apply, not from the input.
        let v = vuln("GHSA-a", &["CVE-2026-9999"], Some("HIGH"), &["1.1"]);

        apply_scan_results(&pool, &asset, std::slice::from_ref(&v))
            .await
            .expect("apply 1");
        let before = only_match(&pool, asset.id).await;
        assert_eq!(before.priority, Priority::High); // HIGH label, not yet in KEV
        assert!(!before.vulnerability.in_kev);

        // KEV learns the CVE (matched via the alias), re-sync the
        // identical record: priority escalates to Critical.
        db::replace_kev_cves(&pool, &["CVE-2026-9999".to_string()])
            .await
            .expect("seed kev");
        apply_scan_results(&pool, &asset, std::slice::from_ref(&v))
            .await
            .expect("apply 2");
        let after = only_match(&pool, asset.id).await;
        assert_eq!(after.priority, Priority::Critical);
        assert!(after.vulnerability.in_kev);
        // Escalation refreshes priority only — lifecycle untouched.
        assert_eq!(after.status, MatchStatus::New);
    }

    #[tokio::test]
    async fn shuffled_resync_keeps_same_representative_match() {
        // DB-level twin of the pure grouping shuffle test: applying
        // the same pair in the opposite order must not churn the
        // match (no Fixed + New pair, same vuln_id).
        let pool = test_pool().await;
        let asset = create(&pool, "requests").await;
        let ghsa = vuln("GHSA-aaaa", &["CVE-2026-1111"], Some("CRITICAL"), &[]);
        let pysec = vuln("PYSEC-2026-222", &["CVE-2026-1111"], None, &["1.0.1"]);

        apply_scan_results(&pool, &asset, &[ghsa.clone(), pysec.clone()])
            .await
            .expect("apply forward");
        let outcome = apply_scan_results(&pool, &asset, &[pysec, ghsa])
            .await
            .expect("apply shuffled");
        assert_eq!(outcome.new_matches, 0);
        assert_eq!(outcome.newly_fixed, 0);
        let detail = only_match(&pool, asset.id).await;
        assert_eq!(detail.vuln_id, "GHSA-aaaa");
        assert_eq!(detail.priority, Priority::High);
    }

    // ---- VW-02 sticky representative (design B) ---------------------
    // Rule: if any group member already has a match row for this asset,
    // the representative is the smallest such member id; otherwise the
    // smallest member id overall (today's rule). Keeps status/first_seen
    // attached to the existing row when a smaller duplicate arrives later.

    #[tokio::test]
    async fn sticky_representative_survives_smaller_duplicate_arriving_later() {
        let pool = test_pool().await;
        let asset = create(&pool, "requests").await;
        let pysec = vuln("PYSEC-2026-222", &["CVE-2026-1111"], None, &["1.0.1"]);

        // Sync 1: only the PYSEC record exists. Acknowledge its match.
        apply_scan_results(&pool, &asset, std::slice::from_ref(&pysec))
            .await
            .expect("apply 1");
        let first = only_match(&pool, asset.id).await;
        assert_eq!(first.vuln_id, "PYSEC-2026-222");
        db::update_match_status(&pool, first.id, MatchStatus::Acknowledged)
            .await
            .expect("acknowledge");

        // Sync 2: the GHSA duplicate (smaller id) now appears, alias-linked.
        let ghsa = vuln("GHSA-aaaa", &["CVE-2026-1111"], Some("CRITICAL"), &[]);
        let outcome = apply_scan_results(&pool, &asset, &[ghsa, pysec])
            .await
            .expect("apply 2");
        assert_eq!(outcome.new_matches, 0, "{outcome:?}");
        assert_eq!(outcome.newly_fixed, 0, "{outcome:?}");

        // Still ONE match, still on PYSEC, still Acknowledged, same row.
        let detail = only_match(&pool, asset.id).await;
        assert_eq!(detail.id, first.id);
        assert_eq!(detail.vuln_id, "PYSEC-2026-222");
        assert_eq!(detail.status, MatchStatus::Acknowledged);
        assert_eq!(detail.first_seen, first.first_seen);
        assert_eq!(detail.priority, Priority::High);
    }

    #[tokio::test]
    async fn sticky_representative_keeps_predecessor_when_groups_merge_via_bridge() {
        let pool = test_pool().await;
        let asset = create(&pool, "requests").await;
        let pysec = vuln("PYSEC-2026-222", &["CVE-1"], None, &["1.1"]);

        // Sync 1: one predecessor group/match, acknowledged.
        apply_scan_results(&pool, &asset, std::slice::from_ref(&pysec))
            .await
            .expect("apply 1");
        let first = only_match(&pool, asset.id).await;
        db::update_match_status(&pool, first.id, MatchStatus::Acknowledged)
            .await
            .expect("acknowledge");

        // Sync 2: a bridge record (smallest id) alias-links CVE-1 and
        // CVE-2, merging PYSEC with a brand-new GHSA-zzzz record into one
        // group. Only PYSEC has an existing match, so it must survive as
        // representative even though two smaller member ids now exist.
        let bridge = vuln("GHSA-aaaa", &["CVE-1", "CVE-2"], Some("CRITICAL"), &[]);
        let zzzz = vuln("GHSA-zzzz", &["CVE-2"], None, &["1.1"]);
        let outcome = apply_scan_results(&pool, &asset, &[zzzz, bridge, pysec])
            .await
            .expect("apply 2");
        assert_eq!(outcome.new_matches, 0, "{outcome:?}");
        assert_eq!(outcome.newly_fixed, 0, "{outcome:?}");

        let detail = only_match(&pool, asset.id).await;
        assert_eq!(detail.id, first.id);
        assert_eq!(detail.vuln_id, "PYSEC-2026-222");
        assert_eq!(detail.status, MatchStatus::Acknowledged);
        assert_eq!(detail.first_seen, first.first_seen);
    }

    #[tokio::test]
    async fn sticky_representative_picks_smallest_of_two_existing_matches() {
        // Documented limitation of design B: if two group members already
        // have matches (two groups merged by a new bridge), the smallest
        // sticky id wins and the OTHER match becomes Fixed via the
        // vanished sweep in this same apply — its user-set status
        // (here Acknowledged) does not transfer.
        let pool = test_pool().await;
        let asset = create(&pool, "requests").await;
        let ghsa_zzzz = vuln("GHSA-zzzz", &["CVE-1"], None, &["1.1"]);
        let pysec = vuln("PYSEC-2026-222", &["CVE-2"], None, &["1.1"]);

        apply_scan_results(&pool, &asset, &[ghsa_zzzz.clone(), pysec.clone()])
            .await
            .expect("apply 1");
        let before = matches_of(&pool, asset.id).await;
        assert_eq!(before.len(), 2);
        let zzzz_id = by_vuln_id(&before, "GHSA-zzzz").id;
        let pysec_id = by_vuln_id(&before, "PYSEC-2026-222").id;
        db::update_match_status(&pool, pysec_id, MatchStatus::Acknowledged)
            .await
            .expect("acknowledge pysec");

        // Bridge merges both groups; its id GHSA-aaaa is smaller than
        // both stickies but has no match row, so it must NOT win.
        let bridge = vuln("GHSA-aaaa", &["CVE-1", "CVE-2"], None, &["1.1"]);
        let outcome = apply_scan_results(&pool, &asset, &[bridge, ghsa_zzzz, pysec])
            .await
            .expect("apply 2");
        assert_eq!(outcome.new_matches, 0, "{outcome:?}");
        assert_eq!(outcome.newly_fixed, 1, "{outcome:?} (the losing sticky)");

        let after = matches_of(&pool, asset.id).await;
        let survivor = by_vuln_id(&after, "GHSA-zzzz");
        assert_eq!(survivor.id, zzzz_id);
        assert_eq!(survivor.status, MatchStatus::New);
        // The losing sticky match is now Fixed (vanished sweep).
        assert_eq!(
            by_vuln_id(&after, "PYSEC-2026-222").status,
            MatchStatus::Fixed
        );
        assert_eq!(by_vuln_id(&after, "PYSEC-2026-222").id, pysec_id);
    }

    #[tokio::test]
    async fn sticky_representative_flips_when_sticky_member_disappears() {
        // Documented limitation of design B: stickiness only helps while
        // the sticky member is still returned. If it disappears
        // (withdrawn upstream), the representative flips to the new
        // smallest member: the old match becomes Fixed and a fresh New
        // match starts, losing the acknowledged/first_seen continuity.
        let pool = test_pool().await;
        let asset = create(&pool, "requests").await;
        let pysec = vuln("PYSEC-2026-222", &["CVE-2026-1111"], None, &["1.1"]);
        let ghsa = vuln("GHSA-aaaa", &["CVE-2026-1111"], None, &["1.1"]);

        apply_scan_results(&pool, &asset, std::slice::from_ref(&pysec))
            .await
            .expect("apply 1");
        let first = only_match(&pool, asset.id).await;
        db::update_match_status(&pool, first.id, MatchStatus::Acknowledged)
            .await
            .expect("acknowledge");

        // GHSA arrives: sticky PYSEC survives (see test 1).
        apply_scan_results(&pool, &asset, &[ghsa.clone(), pysec])
            .await
            .expect("apply 2");
        assert_eq!(only_match(&pool, asset.id).await.vuln_id, "PYSEC-2026-222");

        // PYSEC disappears: flip is unavoidable under design B.
        let outcome = apply_scan_results(&pool, &asset, &[ghsa])
            .await
            .expect("apply 3");
        assert_eq!(outcome.new_matches, 1, "{outcome:?}");
        assert_eq!(outcome.newly_fixed, 1, "{outcome:?}");
        let after = matches_of(&pool, asset.id).await;
        assert_eq!(by_vuln_id(&after, "GHSA-aaaa").status, MatchStatus::New);
        assert_eq!(
            by_vuln_id(&after, "PYSEC-2026-222").status,
            MatchStatus::Fixed
        );
    }

    #[test]
    fn active_sticky_match_beats_fixed_sticky_match() {
        // F-06: a fixed GHSA row must not win the representative over
        // an acknowledged PYSEC row when a bridge record merges them.
        let records = vec![
            vuln("GHSA-aaaa", &["CVE-2026-1111"], None, &["1.1"]),
            vuln("PYSEC-2026-222", &["CVE-2026-1111"], None, &["1.1"]),
        ];
        let groups = group_duplicates(&records);
        assert_eq!(groups.len(), 1);
        let all: BTreeSet<String> = ["GHSA-aaaa".to_string(), "PYSEC-2026-222".to_string()]
            .into_iter()
            .collect();
        let active: BTreeSet<String> = ["PYSEC-2026-222".to_string()].into_iter().collect();
        assert_eq!(
            representative_id(&groups[0], &records, &active, &all),
            "PYSEC-2026-222"
        );
        // With nothing active, the fixed row is the fallback again.
        let none_active: BTreeSet<String> = BTreeSet::new();
        assert_eq!(
            representative_id(&groups[0], &records, &none_active, &all),
            "GHSA-aaaa"
        );
    }

    #[tokio::test]
    async fn apply_for_deleted_asset_is_a_clean_noop() {
        // F-05: sync_all snapshots assets, then queries OSV per asset;
        // a deletion in between must not surface as a failed asset.
        let pool = test_pool().await;
        let asset = create(&pool, "requests").await;
        db::delete_asset(&pool, asset.id).await.expect("delete");
        let v = vuln("GHSA-aaaa", &["CVE-2026-1111"], Some("HIGH"), &["1.1"]);
        let outcome = apply_scan_results(&pool, &asset, std::slice::from_ref(&v))
            .await
            .expect("apply for deleted asset must not error");
        assert_eq!(outcome, ApplyOutcome::default());
        assert!(matches_of(&pool, asset.id).await.is_empty());
    }

    #[tokio::test]
    async fn record_outcome_for_deleted_asset_counts_nothing() {
        // R-03: a skipped apply inflates NO counter — not assets_ok,
        // not assets_failed, not skipped_records.
        let pool = test_pool().await;
        let asset = create(&pool, "requests").await;
        db::delete_asset(&pool, asset.id).await.expect("delete");

        let mut report = SyncReport::default();
        let outcome = Ok(osv::OsvQueryResult {
            vulnerabilities: vec![vuln(
                "GHSA-aaaa",
                &["CVE-2026-1111"],
                Some("HIGH"),
                &["1.1"],
            )],
            skipped_records: 2,
        });
        record_scan_outcome(&pool, &asset, outcome, &mut report).await;

        assert_eq!(report.assets_ok, 0, "{report:?}");
        assert_eq!(report.assets_failed, 0, "{report:?}");
        assert_eq!(report.skipped_records, 0, "{report:?}");
        assert_eq!(report.new_matches, 0, "{report:?}");
        assert_eq!(report.newly_fixed, 0, "{report:?}");
    }

    #[tokio::test]
    async fn apply_skips_stale_snapshot_after_coordinate_or_version_edit() {
        // R-03: results scanned for the OLD coordinates must not land
        // on the edited asset; a notes-only edit still applies.
        let pool = test_pool().await;
        let asset = create(&pool, "lodash").await; // PyPI 1.0.0 (test helper)
        let v = vuln("GHSA-aaaa", &["CVE-2026-1111"], Some("HIGH"), &["1.1"]);

        // Version bump in the DB after the caller's snapshot.
        db::update_asset(
            &pool,
            asset.id,
            &NewAsset {
                name: "lodash".to_string(),
                ecosystem: Ecosystem::PyPI,
                version: "1.0.1".to_string(),
                notes: String::new(),
            },
        )
        .await
        .expect("version edit");
        let status = apply_scan_results_checked(&pool, &asset, std::slice::from_ref(&v))
            .await
            .expect("checked apply after version edit");
        assert_eq!(status, ApplyStatus::Skipped);
        assert!(matches_of(&pool, asset.id).await.is_empty());

        // Coordinate change (name+ecosystem) also skips.
        db::update_asset(
            &pool,
            asset.id,
            &NewAsset {
                name: "axios".to_string(),
                ecosystem: Ecosystem::Npm,
                version: "1.7.0".to_string(),
                notes: String::new(),
            },
        )
        .await
        .expect("coordinate edit");
        let status = apply_scan_results_checked(&pool, &asset, std::slice::from_ref(&v))
            .await
            .expect("checked apply after coordinate edit");
        assert_eq!(status, ApplyStatus::Skipped);
        assert!(matches_of(&pool, asset.id).await.is_empty());

        // Notes-only edit: coordinates unchanged, apply proceeds.
        let asset2 = create(&pool, "requests").await;
        db::update_asset(
            &pool,
            asset2.id,
            &NewAsset {
                name: "requests".to_string(),
                ecosystem: Ecosystem::PyPI,
                version: "1.0.0".to_string(),
                notes: "notes only".to_string(),
            },
        )
        .await
        .expect("notes edit");
        let status = apply_scan_results_checked(&pool, &asset2, std::slice::from_ref(&v))
            .await
            .expect("checked apply after notes edit");
        assert!(matches!(status, ApplyStatus::Applied(_)), "{status:?}");
        assert_eq!(matches_of(&pool, asset2.id).await.len(), 1);
    }

    #[tokio::test]
    async fn apply_scan_results_prefers_active_sticky_over_fixed_sticky() {
        // R-06c (DB-backed F-06): a bridge record merging a Fixed
        // GHSA row with an Acknowledged PYSEC row keeps PYSEC as the
        // representative — Acknowledged survives, GHSA stays Fixed.
        let pool = test_pool().await;
        let asset = create(&pool, "requests").await;
        let ghsa = vuln("GHSA-aaaa", &["CVE-2026-1111"], None, &["1.1"]);
        let pysec = vuln("PYSEC-2026-222", &["CVE-2026-1111"], None, &["1.1"]);
        let bridge = vuln(
            "CVE-2026-1111",
            &["GHSA-aaaa", "PYSEC-2026-222"],
            None,
            &["1.1"],
        );

        apply_scan_results(&pool, &asset, std::slice::from_ref(&ghsa))
            .await
            .expect("apply ghsa");
        apply_scan_results(&pool, &asset, &[])
            .await
            .expect("apply empty fixes ghsa");
        apply_scan_results(&pool, &asset, std::slice::from_ref(&pysec))
            .await
            .expect("apply pysec");
        let pysec_match = by_vuln_id(&matches_of(&pool, asset.id).await, "PYSEC-2026-222").clone();
        db::update_match_status(&pool, pysec_match.id, MatchStatus::Acknowledged)
            .await
            .expect("acknowledge pysec");

        let outcome = apply_scan_results(&pool, &asset, &[ghsa, bridge, pysec])
            .await
            .expect("bridge apply");
        assert_eq!(outcome.new_matches, 0, "{outcome:?}");

        let after = matches_of(&pool, asset.id).await;
        assert_eq!(
            by_vuln_id(&after, "PYSEC-2026-222").status,
            MatchStatus::Acknowledged
        );
        assert_eq!(by_vuln_id(&after, "GHSA-aaaa").status, MatchStatus::Fixed);
    }

    #[tokio::test]
    async fn merged_aliases_and_cvss_land_on_representative() {
        // F-11: the UI reads aliases/CVSS from the representative row,
        // so sibling facts must be merged onto it at apply time.
        let pool = test_pool().await;
        let asset = create(&pool, "requests").await;
        let rep = vuln("GHSA-aaaa", &["SHARED"], None, &["1.1"]);
        let mut sibling = vuln("PYSEC-2026-222", &["SHARED", "CVE-KEV9"], None, &["1.1"]);
        sibling.cvss_vector = Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".to_string());

        apply_scan_results(&pool, &asset, &[rep, sibling])
            .await
            .expect("apply");
        let detail = only_match(&pool, asset.id).await;
        assert_eq!(detail.vuln_id, "GHSA-aaaa");
        assert!(
            detail.vulnerability.aliases.iter().any(|a| a == "CVE-KEV9"),
            "sibling alias missing from representative: {:?}",
            detail.vulnerability.aliases
        );
        assert_eq!(
            detail.vulnerability.cvss_vector.as_deref(),
            Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        );
    }

    #[tokio::test]
    async fn records_with_empty_alias_do_not_group_together() {
        // VW-06: two unrelated records that both (malformedly) carry the
        // empty string as an alias must NOT be treated as duplicates of
        // one issue. Goes through the real OSV parser, which must drop
        // the empty alias before grouping ever sees it.
        let pool = test_pool().await;
        let asset = create(&pool, "requests").await;
        let json =
            br#"{"vulns": [{"id": "GHSA-a", "aliases": [""]}, {"id": "GHSA-b", "aliases": [""]}]}"#;
        let page = osv::parse_osv_response(json, "requests", Ecosystem::PyPI).expect("parses");
        assert_eq!(page.vulnerabilities.len(), 2);
        assert!(page.vulnerabilities.iter().all(|v| v.aliases.is_empty()));

        let outcome = apply_scan_results(&pool, &asset, &page.vulnerabilities)
            .await
            .expect("apply");
        assert_eq!(outcome.new_matches, 2, "{outcome:?}");
        assert_eq!(matches_of(&pool, asset.id).await.len(), 2);
    }

    /// Manual/live check against the real OSV + CISA KEV feeds
    /// (never in CI), exercising the whole pipeline end to end:
    /// in-memory DB -> sync_all (KEV refresh, OSV query, apply) ->
    /// a second sync_all, which must be idempotent (same matches,
    /// no duplicates, nothing spuriously Fixed).
    ///   cargo test -p vulnwatch-core -- --ignored live_sync --nocapture
    #[tokio::test]
    #[ignore = "live network test; run with: cargo test -- --ignored live_sync"]
    async fn live_sync_lodash_is_idempotent() {
        let pool = test_pool().await;
        let asset = db::create_asset(
            &pool,
            &NewAsset {
                name: "lodash".to_string(),
                ecosystem: Ecosystem::Npm,
                version: "4.17.20".to_string(),
                notes: String::new(),
            },
        )
        .await
        .expect("create lodash asset");
        let client = kev::http_client().expect("http client");

        let report1 = sync_all(&pool, &client).await;
        println!("live sync 1: {report1:?}");
        let matches1 = matches_of(&pool, asset.id).await;
        assert!(
            !matches1.is_empty(),
            "lodash 4.17.20 should match known vulnerabilities"
        );
        assert_eq!(report1.assets_ok, 1, "{report1:?}");

        // Second sync over the same feeds: identical match set.
        let report2 = sync_all(&pool, &client).await;
        println!("live sync 2: {report2:?}");
        let matches2 = matches_of(&pool, asset.id).await;
        assert_eq!(
            matches2.len(),
            matches1.len(),
            "second sync changed the match count (not idempotent)"
        );
        let ids1: Vec<&str> = matches1.iter().map(|d| d.vuln_id.as_str()).collect();
        let ids2: Vec<&str> = matches2.iter().map(|d| d.vuln_id.as_str()).collect();
        assert_eq!(ids1, ids2);
        assert_eq!(report2.new_matches, 0, "{report2:?}");
        assert_eq!(report2.newly_fixed, 0, "{report2:?}");
        for d in &matches2 {
            println!(
                "match {} {} priority={} status={}",
                d.vuln_id,
                d.vulnerability.summary,
                d.priority.as_str(),
                d.status.as_str()
            );
            assert_ne!(d.status, MatchStatus::Fixed);
        }
    }
}
