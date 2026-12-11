//! Database pool, migrations, and queries.
//!
//! All SQL here is runtime-checked (`query_as` + `bind`): SQL text is a
//! plain string, values are bound parameters — never string formatting.
//! That means no live database is needed at compile time, and injection
//! through values is impossible by construction.

use std::collections::HashMap;
use std::str::FromStr;
use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{FromRow, SqlitePool};

use crate::error::AppError;
use crate::models::{
    Asset, Ecosystem, Match, MatchDetail, MatchStatus, NewAsset, Priority, Vulnerability,
};

/// Raw vulnerabilities-table row (migration 002 shape). `in_kev` is
/// stored as INTEGER 0/1 and `fixed_versions` as one comma-joined
/// string; `get_vulnerability` converts both back.
#[derive(Debug, FromRow)]
struct VulnRow {
    id: String,
    summary: String,
    published: Option<DateTime<Utc>>,
    modified: Option<DateTime<Utc>>,
    severity: Option<String>,
    cvss_vector: Option<String>,
    in_kev: i64,
    fixed_versions: String,
    source: String,
}

/// Raw assets-table row. `ecosystem` is TEXT in the DB, so it comes back
/// as a String and is converted to the enum by `row_to_asset`.
#[derive(Debug, FromRow)]
struct AssetRow {
    id: i64,
    name: String,
    ecosystem: String,
    version: String,
    notes: String,
    created_at: DateTime<Utc>,
}

/// Raw matches-table row (migration 001 shape). `status`/`priority`
/// are TEXT in the DB, converted to enums by `row_to_match`.
#[derive(Debug, FromRow)]
struct MatchRow {
    id: i64,
    asset_id: i64,
    vuln_id: String,
    status: String,
    priority: String,
    first_seen: DateTime<Utc>,
}

/// Stored enum strings come from our own writes, so a parse failure
/// means the DB holds a value no current code wrote — report it as a
/// Database error (like `row_to_asset`), never a bare panic.
fn stored<T>(value: &str, what: &str) -> Result<T, AppError>
where
    T: FromStr,
    <T as FromStr>::Err: std::fmt::Display,
{
    T::from_str(value)
        .map_err(|e| AppError::Database(format!("stored {what} value is invalid: {e}")))
}

fn row_to_match(row: MatchRow) -> Result<Match, AppError> {
    Ok(Match {
        id: row.id,
        asset_id: row.asset_id,
        vuln_id: row.vuln_id,
        status: stored(&row.status, "match status")?,
        priority: stored(&row.priority, "priority")?,
        first_seen: row.first_seen,
    })
}

/// `fixed_versions` is stored as one comma-joined string (version
/// strings never contain ", " — our validator forbids commas), so
/// splitting is exact. Empty string means "no fix listed".
fn split_fixed_versions(joined: &str) -> Vec<String> {
    if joined.is_empty() {
        Vec::new()
    } else {
        joined.split(", ").map(str::to_string).collect()
    }
}

fn row_to_asset(row: AssetRow) -> Result<Asset, AppError> {
    let ecosystem = Ecosystem::from_str(&row.ecosystem)
        .map_err(|e| AppError::Database(format!("stored ecosystem value is invalid: {e}")))?;
    Ok(Asset {
        id: row.id,
        name: row.name,
        ecosystem,
        version: row.version,
        notes: row.notes,
        created_at: row.created_at,
    })
}

/// Open a connection pool. Foreign keys on (cascades depend on it),
/// WAL journal mode for the file DB, file created if missing, and a
/// 5-second busy timeout: when two writers collide (e.g. a sync
/// transaction while a PATCH lands), SQLite waits up to 5s for the
/// lock instead of failing instantly with "database is locked".
/// `max_connections` is a parameter so tests can use a single
/// connection against an in-memory database. For `sqlite::memory:`
/// it is forced to 1 regardless of the caller's value (VW-07): each
/// extra pool connection would be a private empty database, so
/// migrations and queries could land on different connections and
/// fail with "no such table".
pub async fn connect(database_url: &str, max_connections: u32) -> Result<SqlitePool, AppError> {
    let max_connections = if database_url == "sqlite::memory:" {
        1
    } else {
        max_connections
    };
    let options = if database_url == "sqlite::memory:" {
        SqliteConnectOptions::new().in_memory(true)
    } else {
        SqliteConnectOptions::from_str(database_url)
            .map_err(|e| AppError::Database(format!("invalid DATABASE_URL: {e}")))?
    }
    .create_if_missing(true)
    .foreign_keys(true)
    .busy_timeout(Duration::from_secs(5))
    .journal_mode(SqliteJournalMode::Wal);

    SqlitePoolOptions::new()
        .max_connections(max_connections)
        .connect_with(options)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
}

/// Apply all migrations from the workspace-root `migrations/` folder.
/// `sqlx::migrate!` resolves the path relative to this crate's manifest
/// dir (`core/`), hence `"../migrations"`. Already-applied migrations
/// are recorded in the `_sqlx_migrations` table and skipped.
pub async fn migrate(pool: &SqlitePool) -> Result<(), AppError> {
    sqlx::migrate!("../migrations")
        .run(pool)
        .await
        .map_err(|e| AppError::Database(format!("migration failed: {e}")))?;

    Ok(())
}

/// Message for a UNIQUE-collision on assets. Named as a constant
/// because the HTTP layer (Step 8) distinguishes this one Validation
/// (→ 409 Conflict) from all other Validations (→ 400) by comparing
/// against it — core stays HTTP-agnostic and keeps reporting it as
/// Validation; the status-code translation is the server's job.
pub const DUPLICATE_ASSET_MESSAGE: &str =
    "an asset with this name, ecosystem and version already exists";

/// Translate a write error for callers: a UNIQUE violation on assets is
/// the caller's input colliding with existing data (Validation), while
/// everything else is a genuine database problem. Callers only ever see
/// AppError — sqlx types never leak out of this module.
fn map_write_err(e: sqlx::Error) -> AppError {
    // Typed check (F-11), not a message match: only a real unique
    // violation on assets maps to the caller-facing Validation.
    if e.as_database_error()
        .is_some_and(|d| d.is_unique_violation())
    {
        return AppError::Validation(DUPLICATE_ASSET_MESSAGE.to_string());
    }
    AppError::Database(e.to_string())
}

/// Insert an asset (trimmed name/version stored). A duplicate
/// (name, ecosystem, version) is a Validation error, not a raw SQL error.
pub async fn create_asset(pool: &SqlitePool, input: &NewAsset) -> Result<Asset, AppError> {
    // Defense in depth: validate here too, not only at the HTTP layer,
    // so no future caller can store garbage by forgetting to check.
    input.validate()?;

    let row = sqlx::query_as::<_, AssetRow>(
        "INSERT INTO assets (name, ecosystem, version, notes)
         VALUES (?, ?, ?, ?)
         RETURNING id, name, ecosystem, version, notes, created_at",
    )
    .bind(input.name.trim())
    .bind(input.ecosystem.as_str())
    .bind(input.version.trim())
    .bind(&input.notes)
    .fetch_one(pool)
    .await
    .map_err(map_write_err)?;

    row_to_asset(row)
}

pub async fn get_asset(pool: &SqlitePool, id: i64) -> Result<Asset, AppError> {
    let row = sqlx::query_as::<_, AssetRow>(
        "SELECT id, name, ecosystem, version, notes, created_at
         FROM assets WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::NotFound(format!("asset {id} not found")))?;

    row_to_asset(row)
}

pub async fn list_assets(pool: &SqlitePool) -> Result<Vec<Asset>, AppError> {
    let rows = sqlx::query_as::<_, AssetRow>(
        "SELECT id, name, ecosystem, version, notes, created_at
         FROM assets ORDER BY name, ecosystem, version",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    rows.into_iter().map(row_to_asset).collect()
}

/// Replace an asset's editable fields. Missing id -> NotFound;
/// colliding with another asset -> Validation.
///
/// F-02: when the package coordinates (`name`/`ecosystem`) change,
/// the asset's existing matches are deleted in the same transaction —
/// they describe the old package and must not linger (or be marked
/// Fixed under the new package) until the next sync. A `version`-only
/// or notes-only change keeps matches: the next sync then reports
/// upgraded-away CVEs as newly fixed, which is the useful signal.
pub async fn update_asset(pool: &SqlitePool, id: i64, input: &NewAsset) -> Result<Asset, AppError> {
    input.validate()?;

    let db_err = |e: sqlx::Error| AppError::Database(e.to_string());
    let mut tx = pool.begin().await.map_err(db_err)?;

    let prior = sqlx::query_as::<_, AssetRow>(
        "SELECT id, name, ecosystem, version, notes, created_at
         FROM assets WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| AppError::NotFound(format!("asset {id} not found")))?;

    let coordinates_changed =
        prior.name != input.name.trim() || prior.ecosystem != input.ecosystem.as_str();

    let row = sqlx::query_as::<_, AssetRow>(
        "UPDATE assets SET name = ?, ecosystem = ?, version = ?, notes = ?
         WHERE id = ?
         RETURNING id, name, ecosystem, version, notes, created_at",
    )
    .bind(input.name.trim())
    .bind(input.ecosystem.as_str())
    .bind(input.version.trim())
    .bind(&input.notes)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(map_write_err)?
    .ok_or_else(|| AppError::NotFound(format!("asset {id} not found")))?;

    if coordinates_changed {
        sqlx::query("DELETE FROM matches WHERE asset_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
    }

    tx.commit().await.map_err(db_err)?;
    row_to_asset(row)
}

/// Delete an asset. Its matches are removed by ON DELETE CASCADE.
/// Missing id -> NotFound.
pub async fn delete_asset(pool: &SqlitePool, id: i64) -> Result<(), AppError> {
    let result = sqlx::query("DELETE FROM assets WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound(format!("asset {id} not found")));
    }

    Ok(())
}

/// Replace the whole `kev_cves` table contents in ONE transaction:
/// either the new catalog lands completely, or the old one stays.
/// An empty list is refused outright — a broken/empty download must
/// never wipe the table. Returns the number of CVE IDs stored.
pub async fn replace_kev_cves(pool: &SqlitePool, cve_ids: &[String]) -> Result<usize, AppError> {
    // A failed/empty download parses to an empty list. Refuse it here,
    // before any SQL runs, so the known-good catalog stays put.
    if cve_ids.is_empty() {
        return Err(AppError::Validation(
            "refusing to replace KEV catalog with an empty list".to_string(),
        ));
    }

    // ONE transaction: DELETE + all INSERTs commit together or not at all.
    // If anything fails midway (e.g. duplicate PK), dropping `tx` without
    // commit rolls back — the old catalog survives untouched.
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    sqlx::query("DELETE FROM kev_cves")
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    for cve_id in cve_ids {
        sqlx::query("INSERT INTO kev_cves (cve_id) VALUES (?)")
            .bind(cve_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
    }

    tx.commit()
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(cve_ids.len())
}

/// KEV membership test against ONE explicit connection. The public
/// pool-based helpers below acquire a connection and delegate here;
/// `upsert_vulnerability` calls this directly on its transaction's
/// connection — querying via the pool mid-transaction would grab a
/// *second* connection (and deadlock a 1-connection pool).
async fn kev_contains(conn: &mut SqliteConnection, cve_id: &str) -> Result<bool, AppError> {
    let found: Option<String> = sqlx::query_scalar("SELECT cve_id FROM kev_cves WHERE cve_id = ?")
        .bind(cve_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(found.is_some())
}

/// Is a vulnerability (its id, then each alias in turn) in KEV,
/// checked on one connection.
async fn vuln_in_kev_on(
    conn: &mut SqliteConnection,
    vuln_id: &str,
    aliases: &[String],
) -> Result<bool, AppError> {
    if kev_contains(conn, vuln_id).await? {
        return Ok(true);
    }
    for alias in aliases {
        if kev_contains(conn, alias).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Is this exact CVE ID in the KEV catalog?
pub async fn is_in_kev(pool: &SqlitePool, cve_id: &str) -> Result<bool, AppError> {
    let mut conn = pool
        .acquire()
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    kev_contains(&mut conn, cve_id).await
}

/// Is a vulnerability in KEV, checking its id AND every alias
/// (a GHSA entry whose aliases contain a KEV CVE counts as exploited).
pub async fn vuln_in_kev(
    pool: &SqlitePool,
    vuln_id: &str,
    aliases: &[String],
) -> Result<bool, AppError> {
    let mut conn = pool
        .acquire()
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    vuln_in_kev_on(&mut conn, vuln_id, aliases).await
}

/// Insert or update one vulnerability AND replace its alias set, in
/// ONE transaction. `in_kev` is recomputed from the CURRENT `kev_cves`
/// contents on every call (id or any alias), so a KEV change between
/// two syncs is reflected immediately — never INSERT OR IGNORE.
pub async fn upsert_vulnerability(pool: &SqlitePool, vuln: &Vulnerability) -> Result<(), AppError> {
    let db_err = |e: sqlx::Error| AppError::Database(e.to_string());
    let mut tx = pool.begin().await.map_err(db_err)?;
    // `upsert_vulnerability_on` returns the recomputed in_kev; this
    // standalone wrapper doesn't need it (the stored row has it), so
    // the returned bool is deliberately dropped here.
    upsert_vulnerability_on(&mut tx, vuln).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(())
}

/// The connection-scoped core of `upsert_vulnerability`: same work,
/// but on a caller-supplied connection (usually inside the caller's
/// transaction), and returns the recomputed `in_kev` so the caller can
/// derive priority from the value actually stored.
///
/// Why this split exists: `matcher::apply_scan_results` must write a
/// whole asset's vulnerabilities AND matches in ONE transaction.
/// Calling the pool-based wrapper mid-transaction would grab a SECOND
/// connection — fatal on the 1-connection test pool, and wrong (the
/// outer transaction would commit half-applied work) everywhere else.
/// Passing `&mut tx` reborrows the transaction as a
/// `&mut SqliteConnection` (via `DerefMut`) for each call; the borrow
/// ends when the future completes, so the next statement can
/// reborrow it again.
pub(crate) async fn upsert_vulnerability_on(
    conn: &mut SqliteConnection,
    vuln: &Vulnerability,
) -> Result<bool, AppError> {
    let db_err = |e: sqlx::Error| AppError::Database(e.to_string());

    // Normalize aliases once: sorted, de-duplicated, and never containing
    // the record's own id (stored separately as the primary key).
    // This clones the alias list (small) because we sort/dedup it —
    // the caller's `vuln` is only borrowed, never mutated.
    let mut aliases = vuln.aliases.clone();
    aliases.sort();
    aliases.dedup();
    aliases.retain(|a| a != &vuln.id);

    let fixed_joined = vuln.fixed_versions.join(", ");

    // Recomputed against the CURRENT kev_cves contents, on this very
    // connection, every single upsert — the OSV parser always leaves
    // `in_kev: false`, so the DB is the only honest source.
    let in_kev = vuln_in_kev_on(conn, &vuln.id, &aliases).await?;

    sqlx::query(
        "INSERT INTO vulnerabilities
             (id, summary, published, modified, severity, cvss_vector,
              in_kev, fixed_versions, source)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
             summary = excluded.summary,
             published = excluded.published,
             modified = excluded.modified,
             severity = excluded.severity,
             cvss_vector = excluded.cvss_vector,
             in_kev = excluded.in_kev,
             fixed_versions = excluded.fixed_versions,
             source = excluded.source",
    )
    .bind(&vuln.id)
    .bind(&vuln.summary)
    .bind(vuln.published)
    .bind(vuln.modified)
    .bind(&vuln.severity)
    .bind(&vuln.cvss_vector)
    .bind(if in_kev { 1 } else { 0 })
    .bind(&fixed_joined)
    .bind(&vuln.source)
    .execute(&mut *conn)
    .await
    .map_err(db_err)?;

    // Replace — never append to — the alias set, so stale aliases from
    // an earlier sync can't linger.
    sqlx::query("DELETE FROM vuln_aliases WHERE vuln_id = ?")
        .bind(&vuln.id)
        .execute(&mut *conn)
        .await
        .map_err(db_err)?;
    for alias in &aliases {
        sqlx::query("INSERT INTO vuln_aliases (vuln_id, alias) VALUES (?, ?)")
            .bind(&vuln.id)
            .bind(alias)
            .execute(&mut *conn)
            .await
            .map_err(db_err)?;
    }

    Ok(in_kev)
}

/// Fetch one vulnerability with its aliases and fixed versions.
/// `Ok(None)` when the id is unknown.
pub async fn get_vulnerability(
    pool: &SqlitePool,
    vuln_id: &str,
) -> Result<Option<Vulnerability>, AppError> {
    let row = sqlx::query_as::<_, VulnRow>(
        "SELECT id, summary, published, modified, severity, cvss_vector,
                in_kev, fixed_versions, source
         FROM vulnerabilities WHERE id = ?",
    )
    .bind(vuln_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let Some(row) = row else {
        return Ok(None);
    };

    let aliases: Vec<String> =
        sqlx::query_scalar("SELECT alias FROM vuln_aliases WHERE vuln_id = ? ORDER BY alias")
            .bind(vuln_id)
            .fetch_all(pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

    let fixed_versions = split_fixed_versions(&row.fixed_versions);

    Ok(Some(Vulnerability {
        id: row.id,
        summary: row.summary,
        published: row.published,
        modified: row.modified,
        severity: row.severity,
        cvss_vector: row.cvss_vector,
        in_kev: row.in_kev != 0,
        fixed_versions,
        source: row.source,
        aliases,
    }))
}

/// One joined row for `list_matches`. Every column is aliased to a
/// unique name: three tables each have an `id`, and sqlx's `FromRow`
/// matches by column name, so unaliased duplicates would collide.
/// The `match_*` display facts (KEV flag, severity label, fixed
/// versions) are the MERGED values stored by `apply_scan_results`,
/// not just the representative vulnerability's own fields.
#[derive(Debug, FromRow)]
struct MatchDetailRow {
    match_id: i64,
    match_asset_id: i64,
    match_vuln_id: String,
    status: String,
    priority: String,
    first_seen: DateTime<Utc>,
    match_in_kev: i64,
    match_severity: Option<String>,
    match_fixed_versions: String,
    asset_pk: i64,
    asset_name: String,
    asset_ecosystem: String,
    asset_version: String,
    asset_notes: String,
    asset_created_at: DateTime<Utc>,
    vuln_summary: String,
    vuln_published: Option<DateTime<Utc>>,
    vuln_modified: Option<DateTime<Utc>>,
    vuln_cvss_vector: Option<String>,
    vuln_source: String,
}

fn row_to_match_detail(row: MatchDetailRow, aliases: Vec<String>) -> Result<MatchDetail, AppError> {
    Ok(MatchDetail {
        id: row.match_id,
        asset_id: row.match_asset_id,
        vuln_id: row.match_vuln_id.clone(),
        status: stored(&row.status, "match status")?,
        priority: stored::<Priority>(&row.priority, "priority")?,
        first_seen: row.first_seen,
        asset: Asset {
            id: row.asset_pk,
            name: row.asset_name,
            ecosystem: stored(&row.asset_ecosystem, "ecosystem")?,
            version: row.asset_version,
            notes: row.asset_notes,
            created_at: row.asset_created_at,
        },
        vulnerability: Vulnerability {
            id: row.match_vuln_id,
            summary: row.vuln_summary,
            published: row.vuln_published,
            modified: row.vuln_modified,
            severity: row.match_severity,
            cvss_vector: row.vuln_cvss_vector,
            in_kev: row.match_in_kev != 0,
            fixed_versions: split_fixed_versions(&row.match_fixed_versions),
            source: row.vuln_source,
            aliases,
        },
    })
}

/// Which match statuses `list_matches` should return. The HTTP API
/// (Step 8) maps its `?status=` query parameter onto this:
/// no parameter -> `Active` (the dashboard default view), an
/// explicit status -> `Only(..)`, and `All` exists for callers
/// (sync tests, future admin views) that genuinely want everything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchStatusFilter {
    /// No status condition.
    All,
    /// Exactly this status.
    Only(MatchStatus),
    /// `new` + `acknowledged` only — hides `fixed` (done) and
    /// `ignored` (deliberately dismissed) from the default view.
    Active,
}

/// List matches joined with their asset and vulnerability, most
/// urgent first (`priority_rank` ascending, then `first_seen`
/// ascending; match id breaks remaining ties deterministically).
/// `asset_id: Some(_)` restricts to one asset; `None` lists all.
/// `status` restricts by lifecycle state — see `MatchStatusFilter`.
pub async fn list_matches(
    pool: &SqlitePool,
    asset_id: Option<i64>,
    status: MatchStatusFilter,
) -> Result<Vec<MatchDetail>, AppError> {
    // `(? IS NULL OR m.asset_id = ?)` lets ONE static query serve both
    // the filtered and unfiltered cases: bind the same Option twice.
    // The status clauses work the same way — an `Option<String>` for
    // the exact-status case, and a 0/1 flag for Active — so the SQL
    // text never changes and every value stays a bound parameter.
    // No string-built SQL, so no injection surface.
    let (status_param, active_only): (Option<String>, i64) = match status {
        MatchStatusFilter::All => (None, 0),
        MatchStatusFilter::Only(s) => (Some(s.as_str().to_string()), 0),
        MatchStatusFilter::Active => (None, 1),
    };
    // R-02: both reads run inside one DEFERRED transaction so they
    // share a single WAL read snapshot. Without it, a concurrent
    // status transition (or orphan cleanup) committing between the
    // two queries could make the alias query's subquery exclude a
    // vuln whose match row query 1 already returned — silently
    // yielding `aliases: []` for a row that has aliases.
    let db_err = |e: sqlx::Error| AppError::Database(e.to_string());
    let mut tx = pool.begin().await.map_err(db_err)?;
    let rows = sqlx::query_as::<_, MatchDetailRow>(
        "SELECT m.id AS match_id,
                m.asset_id AS match_asset_id,
                m.vuln_id AS match_vuln_id,
                m.status AS status,
                m.priority AS priority,
                m.first_seen AS first_seen,
                m.in_kev AS match_in_kev,
                m.severity AS match_severity,
                m.fixed_versions AS match_fixed_versions,
                a.id AS asset_pk,
                a.name AS asset_name,
                a.ecosystem AS asset_ecosystem,
                a.version AS asset_version,
                a.notes AS asset_notes,
                a.created_at AS asset_created_at,
                v.summary AS vuln_summary,
                v.published AS vuln_published,
                v.modified AS vuln_modified,
                v.cvss_vector AS vuln_cvss_vector,
                v.source AS vuln_source
         FROM matches m
         JOIN assets a ON a.id = m.asset_id
         JOIN vulnerabilities v ON v.id = m.vuln_id
         WHERE (? IS NULL OR m.asset_id = ?)
           AND (? IS NULL OR m.status = ?)
           AND (? = 0 OR m.status NOT IN ('fixed', 'ignored'))
         ORDER BY m.priority_rank ASC, m.first_seen ASC, m.id ASC",
    )
    .bind(asset_id)
    .bind(asset_id)
    .bind(&status_param)
    .bind(&status_param)
    .bind(active_only)
    .bind(active_only)
    .fetch_all(&mut *tx)
    .await
    .map_err(db_err)?;

    // Aliases live in their own table (one row per alias), so the JOIN
    // above can't carry them without duplicating match rows. F-08: one
    // bulk query for every distinct vuln in the filtered set (same
    // filter bindings, same predicates), accumulated into a HashMap —
    // pure lookup by vuln_id, iteration order never observed. This
    // replaces the old per-vuln query inside the row loop (N+1).
    let mut alias_map: HashMap<String, Vec<String>> = HashMap::new();
    if !rows.is_empty() {
        let alias_rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT va.vuln_id, va.alias
             FROM vuln_aliases va
             WHERE va.vuln_id IN (
                 SELECT DISTINCT m.vuln_id
                 FROM matches m
                 WHERE (? IS NULL OR m.asset_id = ?)
                   AND (? IS NULL OR m.status = ?)
                   AND (? = 0 OR m.status NOT IN ('fixed', 'ignored'))
             )
             ORDER BY va.vuln_id, va.alias",
        )
        .bind(asset_id)
        .bind(asset_id)
        .bind(&status_param)
        .bind(&status_param)
        .bind(active_only)
        .bind(active_only)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        for (vuln_id, alias) in alias_rows {
            alias_map.entry(vuln_id).or_default().push(alias);
        }
    }
    tx.commit().await.map_err(db_err)?;

    let mut details = Vec::with_capacity(rows.len());
    for row in rows {
        // Clone on a hit: rows sharing a vuln_id (same vuln, several
        // assets) each need their own Vec in their MatchDetail.
        let aliases = match alias_map.get(&row.match_vuln_id) {
            Some(cached) => cached.clone(),
            None => Vec::new(),
        };
        details.push(row_to_match_detail(row, aliases)?);
    }
    Ok(details)
}

/// Fetch one match by id; unknown id -> NotFound. The PATCH handler
/// reads the current status through this so it can refuse transitions
/// the API must not allow (VW-05: out of `fixed`).
pub async fn get_match(pool: &SqlitePool, match_id: i64) -> Result<Match, AppError> {
    let row = sqlx::query_as::<_, MatchRow>(
        "SELECT id, asset_id, vuln_id, status, priority, first_seen
         FROM matches WHERE id = ?",
    )
    .bind(match_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::NotFound(format!("match {match_id} not found")))?;

    row_to_match(row)
}

/// Set one match's status (the acknowledge/ignore actions of Step 8
/// call this with `Acknowledged`/`Ignored`). Returns the updated
/// match; unknown id -> NotFound.
///
/// `fixed` is sync-owned: the UPDATE itself refuses to move a match
/// OUT of it, so a concurrent sync cannot be raced by a caller's
/// read-then-write. A fixed match yields a Validation error.
pub async fn update_match_status(
    pool: &SqlitePool,
    match_id: i64,
    status: MatchStatus,
) -> Result<Match, AppError> {
    let row = sqlx::query_as::<_, MatchRow>(
        "UPDATE matches SET status = ? WHERE id = ? AND status != 'fixed'
         RETURNING id, asset_id, vuln_id, status, priority, first_seen",
    )
    .bind(status.as_str())
    .bind(match_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let Some(row) = row else {
        // Zero rows means either no such match or a fixed one. The
        // get_match call tells them apart: Err(NotFound) propagates,
        // a found row means the UPDATE was refused because it is fixed.
        get_match(pool, match_id).await?;
        return Err(AppError::Validation(
            "match is fixed; only sync can change it".to_string(),
        ));
    };

    row_to_match(row)
}

/// Delete vulnerability rows no match references any more (their aliases
/// cascade with them). Without this, every advisory ever seen stays in the
/// DB forever, even after its asset is deleted. Safe by construction: the
/// subquery covers ALL matches, so a vuln still shown anywhere survives.
/// Called after a sync; returns how many rows were removed.
pub async fn delete_orphan_vulnerabilities(pool: &SqlitePool) -> Result<u64, AppError> {
    let result = sqlx::query(
        "DELETE FROM vulnerabilities
         WHERE id NOT IN (SELECT vuln_id FROM matches)",
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_pool() -> SqlitePool {
        // 1 connection: an in-memory SQLite DB exists per connection,
        // so pooling more than one would give each query a fresh empty DB.
        let pool = connect("sqlite::memory:", 1)
            .await
            .expect("connect test db");
        migrate(&pool).await.expect("run migrations");
        pool
    }

    fn sample(name: &str) -> NewAsset {
        NewAsset {
            name: name.to_string(),
            ecosystem: Ecosystem::CratesIo,
            version: "1.0.0".to_string(),
            notes: String::new(),
        }
    }

    #[tokio::test]
    async fn create_get_and_list_roundtrip() {
        let pool = test_pool().await;
        let created = create_asset(&pool, &sample("serde")).await.expect("create");
        assert!(created.id > 0);
        assert_eq!(created.name, "serde");
        assert_eq!(created.ecosystem, Ecosystem::CratesIo);

        let fetched = get_asset(&pool, created.id).await.expect("get");
        assert_eq!(fetched, created);

        let all = list_assets(&pool).await.expect("list");
        assert_eq!(all.len(), 1);
    }

    #[tokio::test]
    async fn trimmed_values_are_stored() {
        let pool = test_pool().await;
        let created = create_asset(&pool, &sample("  serde  "))
            .await
            .expect("create with padded name");
        assert_eq!(created.name, "serde");
        // F-01: a padded version validates and is stored trimmed.
        let mut padded = sample("tokio");
        padded.version = "  1.0.0  ".to_string();
        let created = create_asset(&pool, &padded)
            .await
            .expect("create with padded version");
        assert_eq!(created.version, "1.0.0");
    }

    #[tokio::test]
    async fn memory_database_forces_single_connection_despite_pool_size_8() {
        // VW-07: an in-memory SQLite DB exists per connection, so a pool
        // wider than 1 strands migrations/queries on private empty DBs
        // ("no such table"). connect() must ignore the requested size (8,
        // the production value) for sqlite::memory: and force 1.
        let pool = connect("sqlite::memory:", 8).await.expect("connect");
        migrate(&pool).await.expect("run migrations");

        let mut set = tokio::task::JoinSet::new();
        for i in 0..24 {
            let pool = pool.clone();
            set.spawn(async move { create_asset(&pool, &sample(&format!("mem{i}"))).await });
        }
        let mut failures: Vec<String> = Vec::new();
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => failures.push(e.to_string()),
                Err(e) => failures.push(format!("join error: {e}")),
            }
        }
        assert!(
            failures.is_empty(),
            "concurrent memory-db queries must all succeed, first failures: {:?}",
            &failures[..failures.len().min(3)]
        );
        assert_eq!(list_assets(&pool).await.expect("list").len(), 24);
    }

    #[tokio::test]
    async fn duplicate_asset_is_validation_error() {
        let pool = test_pool().await;
        create_asset(&pool, &sample("serde")).await.expect("first");
        let err = create_asset(&pool, &sample("serde")).await.unwrap_err();
        assert!(matches!(err, AppError::Validation(_)), "got: {err:?}");
    }

    #[tokio::test]
    async fn invalid_input_never_reaches_db() {
        let pool = test_pool().await;
        let bad = sample("evil; DROP TABLE assets");
        let err = create_asset(&pool, &bad).await.unwrap_err();
        assert!(matches!(err, AppError::Validation(_)), "got: {err:?}");
        assert!(list_assets(&pool).await.expect("list").is_empty());
    }

    #[tokio::test]
    async fn update_changes_fields_and_missing_id_is_not_found() {
        let pool = test_pool().await;
        let created = create_asset(&pool, &sample("serde")).await.expect("create");

        let mut changed = sample("tokio");
        changed.version = "1.54.1".to_string();
        let updated = update_asset(&pool, created.id, &changed)
            .await
            .expect("update");
        assert_eq!(updated.name, "tokio");
        assert_eq!(updated.version, "1.54.1");

        let err = update_asset(&pool, 9999, &changed).await.unwrap_err();
        assert!(matches!(err, AppError::NotFound(_)), "got: {err:?}");
    }

    #[tokio::test]
    async fn update_notes_or_version_keeps_matches_but_coordinate_change_clears_them() {
        // F-02: stale matches must not survive a name/ecosystem edit,
        // but notes-only and version-only edits keep them.
        let pool = test_pool().await;
        let created = create_asset(&pool, &sample("serde")).await.expect("create");
        upsert_vulnerability(&pool, &sample_vuln("CVE-2026-0001", &[]))
            .await
            .expect("vuln");
        sqlx::query(
            "INSERT INTO matches (asset_id, vuln_id, priority, priority_rank)
             VALUES (?, ?, 'High', 1)",
        )
        .bind(created.id)
        .bind("CVE-2026-0001")
        .execute(&pool)
        .await
        .expect("insert match");

        // Notes-only edit: match survives.
        let mut notes_only = sample("serde");
        notes_only.notes = "still the payments service".to_string();
        update_asset(&pool, created.id, &notes_only)
            .await
            .expect("notes update");
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM matches")
            .fetch_one(&pool)
            .await
            .expect("count");
        assert_eq!(count, 1, "notes-only edit must keep matches");

        // Version-only edit: match survives (next sync counts fixes).
        let mut version_only = notes_only.clone();
        version_only.version = "1.0.1".to_string();
        update_asset(&pool, created.id, &version_only)
            .await
            .expect("version update");
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM matches")
            .fetch_one(&pool)
            .await
            .expect("count");
        assert_eq!(count, 1, "version-only edit must keep matches");

        // Name change: stale matches are cleared in the same update.
        let renamed = sample("tokio");
        update_asset(&pool, created.id, &renamed)
            .await
            .expect("rename update");
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM matches")
            .fetch_one(&pool)
            .await
            .expect("count");
        assert_eq!(count, 0, "coordinate change must clear stale matches");
    }

    #[tokio::test]
    async fn delete_removes_asset_and_missing_id_is_not_found() {
        let pool = test_pool().await;
        let created = create_asset(&pool, &sample("serde")).await.expect("create");

        delete_asset(&pool, created.id).await.expect("delete");
        let err = get_asset(&pool, created.id).await.unwrap_err();
        assert!(matches!(err, AppError::NotFound(_)), "got: {err:?}");

        let err = delete_asset(&pool, created.id).await.unwrap_err();
        assert!(matches!(err, AppError::NotFound(_)), "got: {err:?}");
    }

    #[tokio::test]
    async fn deleting_asset_cascades_to_matches() {
        let pool = test_pool().await;
        let created = create_asset(&pool, &sample("serde")).await.expect("create");

        // Raw inserts here are test scaffolding: the real match-writing
        // code arrives in Step 6. CASCADE behaviour is what matters.
        sqlx::query("INSERT INTO vulnerabilities (id, source) VALUES (?, 'test')")
            .bind("CVE-2026-0001")
            .execute(&pool)
            .await
            .expect("insert vuln");
        sqlx::query(
            "INSERT INTO matches (asset_id, vuln_id, priority, priority_rank)
             VALUES (?, ?, 'Critical', 0)",
        )
        .bind(created.id)
        .bind("CVE-2026-0001")
        .execute(&pool)
        .await
        .expect("insert match");

        delete_asset(&pool, created.id).await.expect("delete");

        let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM matches")
            .fetch_one(&pool)
            .await
            .expect("count matches");
        assert_eq!(remaining, 0);
    }

    #[tokio::test]
    async fn kev_replace_and_lookup_by_id_and_alias() {
        let pool = test_pool().await;
        let stored = replace_kev_cves(
            &pool,
            &["CVE-2021-44228".to_string(), "CVE-2023-4966".to_string()],
        )
        .await
        .expect("replace");
        assert_eq!(stored, 2);

        assert!(is_in_kev(&pool, "CVE-2021-44228").await.expect("lookup"));
        assert!(!is_in_kev(&pool, "CVE-2099-9999").await.expect("lookup"));

        // GHSA id itself isn't in KEV, but its CVE alias is.
        let aliases = vec!["CVE-2021-44228".to_string()];
        assert!(vuln_in_kev(&pool, "GHSA-jfh8-c2jp-5v3q", &aliases)
            .await
            .expect("alias lookup"));
        assert!(!vuln_in_kev(&pool, "GHSA-xxxx-yyyy-zzzz", &[])
            .await
            .expect("alias lookup"));
    }

    #[tokio::test]
    async fn kev_empty_replace_is_refused_and_table_untouched() {
        let pool = test_pool().await;
        replace_kev_cves(&pool, &["CVE-2021-44228".to_string()])
            .await
            .expect("seed");

        let err = replace_kev_cves(&pool, &[]).await.unwrap_err();
        assert!(matches!(err, AppError::Validation(_)), "got: {err:?}");

        assert!(is_in_kev(&pool, "CVE-2021-44228").await.expect("lookup"));
    }

    #[tokio::test]
    async fn kev_failed_replace_rolls_back_atomically() {
        let pool = test_pool().await;
        replace_kev_cves(&pool, &["CVE-2021-44228".to_string()])
            .await
            .expect("seed");

        // Duplicate ID inside the new list violates the PRIMARY KEY
        // mid-transaction: the whole replacement must roll back,
        // leaving the old catalog intact (no partial delete).
        let dupes = vec!["CVE-2023-4966".to_string(), "CVE-2023-4966".to_string()];
        assert!(replace_kev_cves(&pool, &dupes).await.is_err());

        assert!(is_in_kev(&pool, "CVE-2021-44228").await.expect("lookup"));
        assert!(!is_in_kev(&pool, "CVE-2023-4966").await.expect("lookup"));
    }

    fn sample_vuln(id: &str, aliases: &[&str]) -> Vulnerability {
        Vulnerability {
            id: id.to_string(),
            summary: "test summary".to_string(),
            published: None,
            modified: None,
            severity: Some("HIGH".to_string()),
            cvss_vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".to_string()),
            in_kev: false, // upsert recomputes this; parse-time value is ignored
            fixed_versions: vec!["4.17.21".to_string()],
            source: "osv".to_string(),
            aliases: aliases.iter().map(|a| a.to_string()).collect(),
        }
    }

    #[tokio::test]
    async fn upsert_then_get_roundtrips_fields_and_aliases() {
        let pool = test_pool().await;
        let vuln = sample_vuln("GHSA-35jh-r3h4-6jhm", &["CVE-2021-23337"]);
        upsert_vulnerability(&pool, &vuln).await.expect("upsert");

        let stored = get_vulnerability(&pool, "GHSA-35jh-r3h4-6jhm")
            .await
            .expect("get")
            .expect("row exists");
        assert_eq!(stored.id, vuln.id);
        assert_eq!(stored.severity.as_deref(), Some("HIGH"));
        assert_eq!(stored.cvss_vector, vuln.cvss_vector);
        assert_eq!(stored.fixed_versions, vec!["4.17.21".to_string()]);
        assert!(stored.has_fix());
        assert_eq!(stored.aliases, vec!["CVE-2021-23337".to_string()]);
        assert!(!stored.in_kev); // KEV table empty

        assert!(get_vulnerability(&pool, "GHSA-nope-nope-nope")
            .await
            .expect("get missing")
            .is_none());
    }

    #[tokio::test]
    async fn upsert_recomputes_in_kev_every_time() {
        let pool = test_pool().await;
        let vuln = sample_vuln("GHSA-35jh-r3h4-6jhm", &["CVE-2021-23337"]);

        // Before KEV knows the CVE: not exploited.
        upsert_vulnerability(&pool, &vuln).await.expect("upsert 1");
        let stored = get_vulnerability(&pool, &vuln.id)
            .await
            .expect("get")
            .unwrap();
        assert!(!stored.in_kev);

        // KEV learns the CVE (via the alias), re-upsert same record:
        // in_kev flips to true even though the vuln data didn't change.
        replace_kev_cves(&pool, &["CVE-2021-23337".to_string()])
            .await
            .expect("seed kev");
        upsert_vulnerability(&pool, &vuln).await.expect("upsert 2");
        let stored = get_vulnerability(&pool, &vuln.id)
            .await
            .expect("get")
            .unwrap();
        assert!(stored.in_kev);

        // KEV drops it again: next upsert flips back to false.
        replace_kev_cves(&pool, &["CVE-2021-44228".to_string()])
            .await
            .expect("reseed kev");
        upsert_vulnerability(&pool, &vuln).await.expect("upsert 3");
        let stored = get_vulnerability(&pool, &vuln.id)
            .await
            .expect("get")
            .unwrap();
        assert!(!stored.in_kev);
    }

    #[tokio::test]
    async fn upsert_replaces_alias_set_not_appends() {
        let pool = test_pool().await;
        upsert_vulnerability(&pool, &sample_vuln("GHSA-a", &["CVE-1", "CVE-2"]))
            .await
            .expect("upsert 1");
        upsert_vulnerability(&pool, &sample_vuln("GHSA-a", &["CVE-3"]))
            .await
            .expect("upsert 2");

        let stored = get_vulnerability(&pool, "GHSA-a")
            .await
            .expect("get")
            .unwrap();
        assert_eq!(stored.aliases, vec!["CVE-3".to_string()]);
    }

    #[tokio::test]
    async fn upsert_updates_existing_row_fields() {
        let pool = test_pool().await;
        let mut vuln = sample_vuln("GHSA-a", &[]);
        upsert_vulnerability(&pool, &vuln).await.expect("upsert 1");

        vuln.summary = "corrected summary".to_string();
        vuln.fixed_versions = vec![];
        upsert_vulnerability(&pool, &vuln).await.expect("upsert 2");

        let stored = get_vulnerability(&pool, "GHSA-a")
            .await
            .expect("get")
            .unwrap();
        assert_eq!(stored.summary, "corrected summary");
        assert!(stored.fixed_versions.is_empty());
        assert!(!stored.has_fix());
    }

    #[tokio::test]
    async fn list_matches_joins_orders_and_filters_by_asset() {
        let pool = test_pool().await;
        let a1 = create_asset(&pool, &sample("serde"))
            .await
            .expect("asset 1");
        let a2 = create_asset(&pool, &sample("tokio"))
            .await
            .expect("asset 2");

        // Two vulns on asset 1 (deliberately inserted Low-first,
        // Critical-second, so ORDER BY — not insertion order — is
        // what puts Critical first), one on asset 2.
        upsert_vulnerability(&pool, &sample_vuln("GHSA-low", &[]))
            .await
            .expect("vuln low");
        upsert_vulnerability(&pool, &sample_vuln("CVE-2026-0001", &["GHSA-crit"]))
            .await
            .expect("vuln crit");
        for (asset_id, vuln_id, priority, rank) in [
            (a1.id, "GHSA-low", "Low", 3),
            (a1.id, "CVE-2026-0001", "Critical", 0),
            (a2.id, "GHSA-low", "UpdateNow", 2),
        ] {
            sqlx::query(
                "INSERT INTO matches (asset_id, vuln_id, priority, priority_rank)
                 VALUES (?, ?, ?, ?)",
            )
            .bind(asset_id)
            .bind(vuln_id)
            .bind(priority)
            .bind(rank)
            .execute(&pool)
            .await
            .expect("insert match");
        }

        // Unfiltered: Critical first, then UpdateNow, then Low —
        // across BOTH assets — with joined asset/vuln data present
        // and aliases carried through.
        let all = list_matches(&pool, None, MatchStatusFilter::All)
            .await
            .expect("list all");
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].vuln_id, "CVE-2026-0001");
        assert_eq!(all[0].priority, Priority::Critical);
        assert_eq!(all[0].asset.name, "serde");
        assert_eq!(all[0].vulnerability.aliases, vec!["GHSA-crit".to_string()]);
        assert_eq!(all[1].priority, Priority::UpdateNow);
        assert_eq!(all[2].priority, Priority::Low);

        // Filtered: only that asset's matches, same ordering.
        let only_a1 = list_matches(&pool, Some(a1.id), MatchStatusFilter::All)
            .await
            .expect("list a1");
        assert_eq!(only_a1.len(), 2);
        assert!(only_a1.iter().all(|d| d.asset_id == a1.id));
        assert_eq!(only_a1[0].vuln_id, "CVE-2026-0001");

        let only_a2 = list_matches(&pool, Some(a2.id), MatchStatusFilter::All)
            .await
            .expect("list a2");
        assert_eq!(only_a2.len(), 1);
        assert_eq!(only_a2[0].asset.name, "tokio");
    }

    #[tokio::test]
    async fn list_matches_on_pooled_wal_db_never_returns_partial_alias_state() {
        // R-02 regression: on a pooled, file-backed WAL database, a
        // concurrent writer flipping status and rewriting the alias
        // set (each step one committed transaction, so every snapshot
        // is internally consistent) must never produce a returned row
        // whose aliases were silently dropped by snapshot skew
        // between the matches query and the aliases query.
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "vulnwatch-r02-test-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let db_path = dir.join("wal-list.db");
        let url = format!("sqlite://{}", db_path.display());
        let pool = connect(&url, 4).await.expect("connect pooled wal db");
        migrate(&pool).await.expect("migrate");

        let asset = create_asset(&pool, &sample("serde")).await.expect("asset");
        upsert_vulnerability(
            &pool,
            &sample_vuln("GHSA-wal", &["CVE-2026-0001", "GHSA-x"]),
        )
        .await
        .expect("vuln");
        sqlx::query(
            "INSERT INTO matches (asset_id, vuln_id, priority, priority_rank)
             VALUES (?, 'GHSA-wal', 'High', 1)",
        )
        .bind(asset.id)
        .execute(&pool)
        .await
        .expect("insert match");
        let match_id: i64 = sqlx::query_scalar("SELECT id FROM matches WHERE asset_id = ?")
            .bind(asset.id)
            .fetch_one(&pool)
            .await
            .expect("match id");

        // Writer: flip Active<->Ignored and rewrite aliases atomically
        // (delete + reinsert in one transaction), 30 rounds.
        let writer_pool = pool.clone();
        let writer = tokio::spawn(async move {
            for round in 0..30 {
                let status = if round % 2 == 0 {
                    MatchStatus::Ignored
                } else {
                    MatchStatus::New
                };
                let _ = update_match_status(&writer_pool, match_id, status).await;
                if let Ok(mut tx) = writer_pool.begin().await {
                    let _ = sqlx::query("DELETE FROM vuln_aliases WHERE vuln_id = 'GHSA-wal'")
                        .execute(&mut *tx)
                        .await;
                    for alias in ["CVE-2026-0001", "GHSA-x"] {
                        let _ = sqlx::query(
                            "INSERT INTO vuln_aliases (vuln_id, alias) VALUES ('GHSA-wal', ?)",
                        )
                        .bind(alias)
                        .execute(&mut *tx)
                        .await;
                    }
                    let _ = tx.commit().await;
                }
            }
        });

        // Reader: every row list_matches returns (Active view) must
        // carry the full alias set — never a torn snapshot.
        for _ in 0..30 {
            let rows = list_matches(&pool, None, MatchStatusFilter::Active)
                .await
                .expect("list matches");
            for row in &rows {
                assert_eq!(
                    row.vulnerability.aliases,
                    vec!["CVE-2026-0001".to_string(), "GHSA-x".to_string()],
                    "torn snapshot: row returned without its aliases"
                );
            }
        }
        let _ = writer.await;
        pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn list_matches_status_filters() {
        let pool = test_pool().await;
        let asset = create_asset(&pool, &sample("serde")).await.expect("asset");
        // One match per status, all for this asset.
        for (vuln_id, status) in [
            ("GHSA-new", "new"),
            ("GHSA-ack", "acknowledged"),
            ("GHSA-fix", "fixed"),
            ("GHSA-ign", "ignored"),
        ] {
            upsert_vulnerability(&pool, &sample_vuln(vuln_id, &[]))
                .await
                .expect("vuln");
            sqlx::query(
                "INSERT INTO matches (asset_id, vuln_id, status, priority, priority_rank)
                 VALUES (?, ?, ?, 'Low', 3)",
            )
            .bind(asset.id)
            .bind(vuln_id)
            .bind(status)
            .execute(&pool)
            .await
            .expect("insert match");
        }

        let all = list_matches(&pool, Some(asset.id), MatchStatusFilter::All)
            .await
            .expect("all");
        assert_eq!(all.len(), 4);

        // Active = the API's default view: fixed/ignored hidden.
        let active = list_matches(&pool, Some(asset.id), MatchStatusFilter::Active)
            .await
            .expect("active");
        assert_eq!(active.len(), 2);
        assert!(active
            .iter()
            .all(|d| matches!(d.status, MatchStatus::New | MatchStatus::Acknowledged)));

        let fixed = list_matches(
            &pool,
            Some(asset.id),
            MatchStatusFilter::Only(MatchStatus::Fixed),
        )
        .await
        .expect("only fixed");
        assert_eq!(fixed.len(), 1);
        assert_eq!(fixed[0].vuln_id, "GHSA-fix");
    }

    #[tokio::test]
    async fn update_match_status_changes_status_and_missing_id_is_not_found() {
        let pool = test_pool().await;
        let asset = create_asset(&pool, &sample("serde")).await.expect("create");
        upsert_vulnerability(&pool, &sample_vuln("GHSA-a", &[]))
            .await
            .expect("vuln");
        sqlx::query(
            "INSERT INTO matches (asset_id, vuln_id, priority, priority_rank)
             VALUES (?, 'GHSA-a', 'Low', 3)",
        )
        .bind(asset.id)
        .execute(&pool)
        .await
        .expect("insert match");
        let before = list_matches(&pool, None, MatchStatusFilter::All)
            .await
            .expect("list");
        assert_eq!(before[0].status, MatchStatus::New);

        let updated = update_match_status(&pool, before[0].id, MatchStatus::Acknowledged)
            .await
            .expect("acknowledge");
        assert_eq!(updated.status, MatchStatus::Acknowledged);
        assert_eq!(updated.vuln_id, "GHSA-a");

        let err = update_match_status(&pool, 9999, MatchStatus::Ignored)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::NotFound(_)), "got: {err:?}");
    }

    #[tokio::test]
    async fn update_match_status_refuses_to_move_a_fixed_match() {
        let pool = test_pool().await;
        let asset = create_asset(&pool, &sample("serde")).await.expect("asset");
        upsert_vulnerability(&pool, &sample_vuln("GHSA-a", &[]))
            .await
            .expect("vuln");
        sqlx::query(
            "INSERT INTO matches (asset_id, vuln_id, status, priority, priority_rank)
             VALUES (?, 'GHSA-a', 'fixed', 'Low', 3)",
        )
        .bind(asset.id)
        .execute(&pool)
        .await
        .expect("insert match");
        let id: i64 = sqlx::query_scalar("SELECT id FROM matches")
            .fetch_one(&pool)
            .await
            .expect("id");

        // The guard lives in the UPDATE itself, so it holds even if a sync
        // fixes the match between any earlier read and this write.
        let err = update_match_status(&pool, id, MatchStatus::Acknowledged)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Validation(_)), "got: {err:?}");
        assert_eq!(
            get_match(&pool, id).await.expect("get").status,
            MatchStatus::Fixed
        );

        // Unknown id is still NotFound, not the fixed refusal.
        let err = update_match_status(&pool, 9999, MatchStatus::Ignored)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::NotFound(_)), "got: {err:?}");
    }

    #[tokio::test]
    async fn orphan_vulnerabilities_are_deleted_but_matched_ones_kept() {
        let pool = test_pool().await;
        let asset = create_asset(&pool, &sample("serde")).await.expect("asset");
        upsert_vulnerability(&pool, &sample_vuln("GHSA-keep", &["CVE-KEEP"]))
            .await
            .expect("keep");
        upsert_vulnerability(&pool, &sample_vuln("GHSA-orphan", &["CVE-ORPHAN"]))
            .await
            .expect("orphan");
        sqlx::query(
            "INSERT INTO matches (asset_id, vuln_id, priority, priority_rank)
             VALUES (?, 'GHSA-keep', 'Low', 3)",
        )
        .bind(asset.id)
        .execute(&pool)
        .await
        .expect("insert match");

        let removed = delete_orphan_vulnerabilities(&pool).await.expect("cleanup");
        assert_eq!(removed, 1);
        assert!(get_vulnerability(&pool, "GHSA-keep")
            .await
            .expect("get kept")
            .is_some());
        assert!(get_vulnerability(&pool, "GHSA-orphan")
            .await
            .expect("get orphan")
            .is_none());
        // The orphan's aliases went with it (ON DELETE CASCADE).
        let leftover_aliases: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM vuln_aliases WHERE vuln_id = 'GHSA-orphan'")
                .fetch_one(&pool)
                .await
                .expect("count aliases");
        assert_eq!(leftover_aliases, 0);
    }
}
