//! OSV.dev client: ask "what vulnerabilities affect package X version Y?"
//!
//! Two layers, like the KEV client:
//! - `query_osv()` — network: POST /v1/query per asset, follows
//!   `next_page_token` pagination up to a hard page limit, size-capped
//!   streaming, one reused reqwest client (built by `kev::http_client`).
//! - `parse_osv_response()` — pure: bytes in, vulnerabilities out.
//!   Offline-testable against saved fixtures; never panics on bad JSON.
//!
//! Why plain /v1/query and not /v1/querybatch? Querybatch is one POST
//! for many packages, but it returns only ids — we'd still need a
//! follow-up request per record to get details. Per-asset /v1/query
//! returns full records directly. For a personal watchlist (tens of
//! assets, synced on demand) the extra round-trips cost nothing.
//!
//! Severity handling (Option A, decided after inspecting real OSV
//! responses): OSV gives a LABEL at `database_specific.severity`
//! ("LOW"/"MODERATE"/"HIGH"/"CRITICAL", GHSA records only) and a raw
//! CVSS vector string at `severity[].score`. There is NO numeric score
//! anywhere, so we store the label (used for priority in Step 6:
//! label CRITICAL or HIGH => High; missing label falls through) and keep the
//! vector for display only. No CVSS crate.

use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::error::AppError;
use crate::models::{Ecosystem, Vulnerability};

/// OSV query endpoint (full records for one package+version).
pub const OSV_QUERY_URL: &str = "https://api.osv.dev/v1/query";

/// Per-page response size cap while streaming (OSV caps HTTP/1.1
/// responses at 32 MiB server-side; we stay under that).
const MAX_OSV_PAGE_BYTES: usize = 32 * 1024 * 1024;

/// Aggregate cap across all pages of ONE query. The per-page cap alone
/// still allows MAX_PAGES × 32 MiB in memory; this bounds the whole scan.
/// Personal-scale OSV answers are kilobytes, so 64 MiB is generous.
const MAX_OSV_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// Hard stop on pagination: a runaway token loop must terminate.
const MAX_PAGES: usize = 10;

/// Stored summaries are capped so a verbose feed can't bloat the DB
/// (or the dashboard) with multi-kilobyte `details` text.
const MAX_SUMMARY_LEN: usize = 500;

/// One parsed page of OSV results.
#[derive(Debug, Clone, PartialEq)]
pub struct OsvPage {
    pub vulnerabilities: Vec<Vulnerability>,
    /// Records dropped: withdrawn, or missing an id.
    pub skipped: usize,
    /// Present when OSV has another page; feed back as `page_token`.
    pub next_page_token: Option<String>,
}

/// One OSV query's outcome: the vulnerabilities plus how many records
/// were dropped along the way (withdrawn / id-less). `sync_all` (Step 6)
/// reports the skipped count, so the counted query below is the real
/// implementation and `query_osv` is a thin wrapper keeping the Step 5
/// signature for existing callers/tests.
#[derive(Debug, Clone, PartialEq)]
pub struct OsvQueryResult {
    pub vulnerabilities: Vec<Vulnerability>,
    pub skipped_records: usize,
}

/// Query OSV for one asset, following pagination up to `MAX_PAGES`.
/// Returns just the vulnerabilities (Step 5 signature).
pub async fn query_osv(
    client: &reqwest::Client,
    asset_name: &str,
    ecosystem: Ecosystem,
    version: &str,
) -> Result<Vec<Vulnerability>, AppError> {
    // Moving one field out of an owned struct: `query_osv_counted`
    // returns ownership, so `.vulnerabilities` moves the Vec out and
    // the skipped count is simply dropped here. No clone needed.
    Ok(query_osv_counted(client, asset_name, ecosystem, version)
        .await?
        .vulnerabilities)
}

/// Query OSV for one asset (package + ecosystem + version), following
/// pagination up to `MAX_PAGES` pages, and count skipped records.
/// The client is borrowed from the caller — build it once with
/// `kev::http_client()` and reuse it for every asset (and every feed).
pub async fn query_osv_counted(
    client: &reqwest::Client,
    asset_name: &str,
    ecosystem: Ecosystem,
    version: &str,
) -> Result<OsvQueryResult, AppError> {
    let mut all: Vec<Vulnerability> = Vec::new();
    let mut skipped_records = 0usize;
    let mut page_token: Option<String> = None;
    let mut pages_fetched: usize = 0;
    let mut total_bytes: usize = 0;

    loop {
        let bytes = fetch_page(
            client,
            asset_name,
            ecosystem,
            version,
            page_token.as_deref(),
        )
        .await?;
        add_page_bytes(&mut total_bytes, bytes.len())?;
        let page = parse_osv_response(&bytes, asset_name, ecosystem)?;
        pages_fetched += 1;
        skipped_records += page.skipped;
        all.extend(page.vulnerabilities);

        // Follow OSV's cursor while it offers one — but never past the
        // hard page limit, so a looping token can't spin forever. A token
        // still remaining at the limit means this result set is incomplete:
        // Err, so the caller treats the query as failed and touches
        // nothing (VW-03) instead of marking unfetched matches Fixed.
        page_token = advance_pagination(pages_fetched, page.next_page_token)?;
        if page_token.is_none() {
            break;
        }
    }

    Ok(OsvQueryResult {
        vulnerabilities: all,
        skipped_records,
    })
}

/// Canonical PyPI package name (PEP 503): lowercased, with every run
/// of `-`, `_`, `.` collapsed to a single `-`. So `zope.interface`,
/// `Zope-Interface` and `zope__interface` are all the same package to
/// PyPI — and must be the same package to our `affected[]` matching,
/// or we'd miss fixed versions (and understate `has_fix`).
fn normalize_pypi_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    // True while we're inside a run of separators: further separators
    // in the run add nothing (that's the "runs collapse to one" rule),
    // and a leading run emits nothing at all.
    let mut in_separator_run = false;
    for c in name.chars() {
        if matches!(c, '-' | '_' | '.') {
            if !in_separator_run && !out.is_empty() {
                out.push('-');
            }
            in_separator_run = true;
        } else {
            // char::to_lowercase yields an iterator (some chars expand
            // to several); extend copies each into the output.
            out.extend(c.to_lowercase());
            in_separator_run = false;
        }
    }
    // A trailing separator run left one dangling '-' above; drop it.
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Does an `affected[]` package name refer to the watched asset?
/// PyPI names are compared after PEP 503 normalization; every other
/// ecosystem keeps the plain case-insensitive comparison (npm/Go/
/// crates.io names are not canonicalized the PyPI way).
fn package_names_match(asset_name: &str, affected_name: &str, ecosystem: Ecosystem) -> bool {
    if ecosystem == Ecosystem::PyPI {
        normalize_pypi_name(asset_name) == normalize_pypi_name(affected_name)
    } else {
        affected_name.eq_ignore_ascii_case(asset_name)
    }
}

/// One POST /v1/query page: JSON body in, size-capped bytes out.
async fn fetch_page(
    client: &reqwest::Client,
    asset_name: &str,
    ecosystem: Ecosystem,
    version: &str,
    page_token: Option<&str>,
) -> Result<Vec<u8>, AppError> {
    let mut body = serde_json::json!({
        "package": { "name": asset_name, "ecosystem": ecosystem.as_str() },
        "version": version,
    });
    if let Some(token) = page_token {
        body["page_token"] = serde_json::json!(token);
    }

    let response = client
        .post(OSV_QUERY_URL)
        .json(&body)
        .send()
        .await
        .map_err(|e| AppError::Network(e.to_string()))?;

    if !response.status().is_success() {
        return Err(AppError::Network(format!(
            "OSV query returned HTTP {}",
            response.status().as_u16()
        )));
    }

    crate::kev::read_body_capped(response, MAX_OSV_PAGE_BYTES).await
}

/// Parse one OSV response body. Pure: no network, no DB.
///
/// The asset's name+ecosystem decide which `affected[]` entries are
/// "ours" when extracting fixed versions — OSV records routinely list
/// sibling packages (lodash-es next to lodash) that must be ignored.
pub fn parse_osv_response(
    bytes: &[u8],
    asset_name: &str,
    ecosystem: Ecosystem,
) -> Result<OsvPage, AppError> {
    // Same boundary rule as KEV: bad JSON is AppError::Parse, and the
    // root must be an object (serde structs would otherwise accept a
    // bare "[]" as an all-defaults response). F-03: first-byte check
    // instead of building a serde_json::Value DOM for up to 32 MiB.
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(AppError::Parse(
            "OSV response root is not an object".to_string(),
        ));
    }
    let feed: OsvResponseRaw = serde_json::from_slice(bytes)
        .map_err(|e| AppError::Parse(format!("OSV response JSON: {e}")))?;

    let mut vulnerabilities: Vec<Vulnerability> = Vec::new();
    let mut skipped = 0usize;
    for record in feed.vulns {
        // The converter returns None for withdrawn / id-less records;
        // both are dropped and counted, never stored.
        match record_to_vulnerability(record, asset_name, ecosystem) {
            Some(vuln) => vulnerabilities.push(vuln),
            None => skipped += 1,
        }
    }

    Ok(OsvPage {
        vulnerabilities,
        skipped,
        next_page_token: feed.next_page_token.filter(|t| !t.is_empty()),
    })
}

/// Convert one raw OSV record into our normalized `Vulnerability`.
/// Returns `None` for records that must never alert anyone: withdrawn
/// records, and records with a missing/empty id. `in_kev` stays false
/// here — `db::upsert_vulnerability` recomputes it against the live
/// KEV table on every write.
fn record_to_vulnerability(
    record: OsvVulnRaw,
    asset_name: &str,
    ecosystem: Ecosystem,
) -> Option<Vulnerability> {
    if record.withdrawn.is_some() {
        return None;
    }
    // `?` on Option: no usable id -> early-return None from this fn.
    // A whitespace-only id is no id (trim before the emptiness check,
    // and store the trimmed form).
    let id = record
        .id
        .filter(|id| !id.trim().is_empty())
        .map(|id| id.trim().to_string())?;
    // Summary fallback chain, then cap. `.filter` on Option keeps the
    // value only if it passes the test — an empty/whitespace summary
    // falls through to details instead of becoming "", and a
    // whitespace-only details falls through to "" the same way.
    let summary = record
        .summary
        .filter(|s| !s.trim().is_empty())
        .or_else(|| record.details.filter(|d| !d.trim().is_empty()))
        .unwrap_or_default();
    let summary: String = summary.trim().chars().take(MAX_SUMMARY_LEN).collect();

    // Option A: label from database_specific.severity (may be null or
    // the whole object absent) ...
    let severity = record
        .database_specific
        .and_then(|ds| ds.severity)
        .filter(|s| !s.is_empty());

    // ... and the raw CVSS vector for display: prefer a non-empty
    // CVSS_V3, then CVSS_V4, then CVSS_V2, then any non-empty entry
    // (F-11: an empty CVSS_V3 entry must not shadow a usable vector).
    let cvss_vector = ["CVSS_V3", "CVSS_V4", "CVSS_V2"]
        .iter()
        .find_map(|&kind| {
            record
                .severity
                .iter()
                .find(|s| s.type_ == kind && !s.score.is_empty())
        })
        .or_else(|| record.severity.iter().find(|s| !s.score.is_empty()))
        .map(|s| s.score.clone());

    // Fixed versions: ONLY from affected[] entries that are actually
    // this package (ecosystem must equal our canonical OSV string;
    // name matching is PyPI-normalized for PyPI, case-insensitive
    // otherwise — see `package_names_match`). Sibling packages in the
    // same record (lodash-es, a RubyGems lodash) are ignored.
    let mut fixed_versions: Vec<String> = Vec::new();
    for affected in &record.affected {
        let ours = affected.package.ecosystem == ecosystem.as_str()
            && package_names_match(asset_name, &affected.package.name, ecosystem);
        if !ours {
            continue;
        }
        for range in &affected.ranges {
            for event in &range.events {
                if let Some(fixed) = &event.fixed {
                    // VW-06 normalization: drop empty fixed versions and
                    // values containing ", " — neither can round-trip
                    // through the ", "-joined storage format, and an empty
                    // string must not make has_fix() true in memory while
                    // reading back as "no fix" from the DB.
                    if !fixed.trim().is_empty()
                        && !fixed.contains(", ")
                        && !fixed_versions.contains(fixed)
                    {
                        fixed_versions.push(fixed.clone());
                    }
                }
            }
        }
    }

    // VW-06 normalization: trim aliases and drop empty/whitespace-only entries
    // (which would spuriously group unrelated records sharing "") as well as
    // the record's own id (already the primary key, not an alias).
    let mut aliases: Vec<String> = record
        .aliases
        .into_iter()
        .filter_map(|a| {
            let trimmed = a.trim();
            (!trimmed.is_empty() && trimmed != id).then(|| trimmed.to_owned())
        })
        .collect();
    aliases.sort();
    aliases.dedup();

    Some(Vulnerability {
        id,
        summary,
        published: record.published,
        modified: record.modified,
        severity,
        cvss_vector,
        in_kev: false,
        fixed_versions,
        source: "osv".to_string(),
        aliases,
    })
}

/// Add one page's byte count to the running total. `Err` once the
/// aggregate cap is crossed: like the pagination limit, an oversized
/// multi-page answer is treated as a FAILED query so the caller touches
/// no matches instead of applying a partial scan. Pure, so the limit
/// logic is testable without a network.
fn add_page_bytes(total: &mut usize, page_bytes: usize) -> Result<(), AppError> {
    *total = total.checked_add(page_bytes).unwrap_or(usize::MAX);
    if *total > MAX_OSV_TOTAL_BYTES {
        return Err(AppError::Network(format!(
            "OSV response exceeded the total size limit of {MAX_OSV_TOTAL_BYTES} bytes across pages; treating the query as failed"
        )));
    }
    Ok(())
}

/// Decide whether to follow another page. Pure, so the loop's stopping
/// behaviour is testable without a network.
///
/// - Non-empty token under the limit: `Ok(Some(token))` — fetch next page.
/// - No/empty token: `Ok(None)` — scan complete.
/// - Non-empty token at/over the limit: `Err` — OSV has more pages we did
///   not fetch, so the accumulated result is incomplete and must not be
///   treated as a successful scan (VW-03). `pub(crate)` because the
///   matcher tests drive the truncation-`Err` through the same
///   untouched-on-error path `sync_all` uses.
pub(crate) fn advance_pagination(
    pages_fetched: usize,
    token: Option<String>,
) -> Result<Option<String>, AppError> {
    let token = token.filter(|t| !t.is_empty());
    if token.is_some() && pages_fetched >= MAX_PAGES {
        return Err(AppError::Network(format!(
            "OSV pagination truncated at {MAX_PAGES} pages with more results available; \
             treating the query as failed so no matches are marked Fixed"
        )));
    }
    Ok(token)
}

// ---- Raw wire shapes (private): only the fields we read are modeled.
// Everything else in the JSON is ignored by serde.

#[derive(Debug, Deserialize)]
struct OsvResponseRaw {
    #[serde(default)]
    vulns: Vec<OsvVulnRaw>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OsvVulnRaw {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    details: Option<String>,
    #[serde(default)]
    published: Option<DateTime<Utc>>,
    #[serde(default)]
    modified: Option<DateTime<Utc>>,
    /// Present (a timestamp string) iff OSV withdrew this record.
    #[serde(default)]
    withdrawn: Option<String>,
    #[serde(default)]
    severity: Vec<OsvSeverityRaw>,
    #[serde(default)]
    database_specific: Option<OsvDatabaseSpecificRaw>,
    #[serde(default)]
    affected: Vec<OsvAffectedRaw>,
}

#[derive(Debug, Deserialize)]
struct OsvSeverityRaw {
    #[serde(rename = "type", default)]
    type_: String,
    #[serde(rename = "score", default)]
    score: String,
}

#[derive(Debug, Deserialize)]
struct OsvDatabaseSpecificRaw {
    /// "LOW" | "MODERATE" | "HIGH" | "CRITICAL" when the source set one.
    /// Null for PYSEC/RUSTSEC-sourced records (verified live).
    #[serde(default)]
    severity: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OsvAffectedRaw {
    #[serde(default)]
    package: OsvPackageRaw,
    #[serde(default)]
    ranges: Vec<OsvRangeRaw>,
}

#[derive(Debug, Default, Deserialize)]
struct OsvPackageRaw {
    #[serde(default)]
    name: String,
    #[serde(default)]
    ecosystem: String,
}

#[derive(Debug, Deserialize)]
struct OsvRangeRaw {
    #[serde(default)]
    events: Vec<OsvEventRaw>,
}

#[derive(Debug, Default, Deserialize)]
struct OsvEventRaw {
    #[serde(default)]
    fixed: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(fixture: &[u8], name: &str, eco: Ecosystem) -> OsvPage {
        parse_osv_response(fixture, name, eco).expect("fixture parses")
    }

    #[test]
    fn non_object_roots_are_parse_errors() {
        // F-03 regression: the single-pass first-byte root check must
        // reject arrays/scalars/garbage exactly like the old DOM check.
        for bad in [&b"[]"[..], b"42", b"not json", b""] {
            let err = parse_osv_response(bad, "serde", Ecosystem::CratesIo).unwrap_err();
            assert!(matches!(err, AppError::Parse(_)), "input {bad:?}: {err:?}");
        }
    }

    #[test]
    fn whitespace_only_id_is_skipped_and_counted() {
        // A whitespace-only id is no id: the record is dropped and
        // counted in `skipped`, never stored under "   ".
        let json = br#"{"vulns": [
            {"id": "   ", "summary": "no usable id"},
            {"id": "GHSA-ok", "details": "   ", "aliases": ["   ", "  GHSA-ok  ", "  CVE-2026-1  "]}
        ]}"#;
        let page = parse_osv_response(json, "serde", Ecosystem::CratesIo).expect("parses");
        assert_eq!(page.vulnerabilities.len(), 1);
        assert_eq!(page.skipped, 1);
        assert_eq!(page.vulnerabilities[0].id, "GHSA-ok");
        // Whitespace-only details fall through the summary chain to "".
        assert_eq!(page.vulnerabilities[0].summary, "");
        assert_eq!(page.vulnerabilities[0].aliases, vec!["CVE-2026-1"]);
    }

    #[test]
    fn pypi_names_normalize_per_pep503() {
        // The canonical example: dot vs dash vs case are one package.
        assert_eq!(normalize_pypi_name("zope.interface"), "zope-interface");
        assert_eq!(normalize_pypi_name("Zope-Interface"), "zope-interface");
        assert_eq!(normalize_pypi_name("ZOPE.INTERFACE"), "zope-interface");
        // Runs of mixed separators collapse to ONE dash.
        assert_eq!(normalize_pypi_name("zope__interface"), "zope-interface");
        assert_eq!(normalize_pypi_name("zope.-_interface"), "zope-interface");
        assert_eq!(normalize_pypi_name("a..b"), "a-b");
        // Non-PyPI ecosystems do NOT get this treatment (plain
        // case-insensitive compare): a dot stays a dot there.
        assert!(package_names_match(
            "zope.interface",
            "Zope.Interface",
            Ecosystem::Npm
        ));
        assert!(!package_names_match(
            "zope.interface",
            "zope-interface",
            Ecosystem::Npm
        ));
    }

    #[test]
    fn pypi_affected_entry_matches_asset_under_any_spelling() {
        // Asset watched as "zope.interface"; OSV's affected[] entry
        // spells it "zope-interface". The fixed event must be picked
        // up (one run of separators in the asset name, dash in OSV's).
        let json = br#"{"vulns": [{
            "id": "PYSEC-2023-1",
            "affected": [{
                "package": {"name": "zope-interface", "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "5.5"}]}]
            }, {
                "package": {"name": "zope-interface-fork", "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM",
                            "events": [{"fixed": "9.9"}]}]
            }]
        }]}"#;
        let page = parse_osv_response(json, "zope.interface", Ecosystem::PyPI).expect("parses");
        assert_eq!(page.vulnerabilities.len(), 1);
        // Our package's fix only — the sibling fork's 9.9 is excluded.
        assert_eq!(
            page.vulnerabilities[0].fixed_versions,
            vec!["5.5".to_string()]
        );
        assert!(page.vulnerabilities[0].has_fix());

        // And the mirror image: OSV writes the dot, the asset the dash,
        // with a separator run and shouty case thrown in.
        let json2 = br#"{"vulns": [{
            "id": "PYSEC-2023-1",
            "affected": [{
                "package": {"name": "Zope.Interface", "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM",
                            "events": [{"fixed": "5.5"}]}]
            }]
        }]}"#;
        let page = parse_osv_response(json2, "zope__INTERFACE", Ecosystem::PyPI).expect("parses");
        assert_eq!(
            page.vulnerabilities[0].fixed_versions,
            vec!["5.5".to_string()]
        );
    }

    #[test]
    fn cvss_record_gives_label_vector_alias_and_fix() {
        let page = parse(
            include_bytes!("../tests/fixtures/osv_lodash_cvss.json"),
            "lodash",
            Ecosystem::Npm,
        );
        assert_eq!(page.skipped, 0);
        assert_eq!(page.vulnerabilities.len(), 1);
        let v = &page.vulnerabilities[0];
        assert_eq!(v.id, "GHSA-35jh-r3h4-6jhm");
        assert_eq!(v.severity.as_deref(), Some("HIGH"));
        assert_eq!(
            v.cvss_vector.as_deref(),
            Some("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H")
        );
        assert_eq!(v.aliases, vec!["CVE-2021-23337".to_string()]);
        // Only lodash's own fixed event; lodash-es/lodash-rails excluded.
        assert_eq!(v.fixed_versions, vec!["4.17.21".to_string()]);
        assert!(v.has_fix());
        assert!(!v.in_kev); // parse-time default; upsert recomputes
        assert_eq!(v.source, "osv");
    }

    #[test]
    fn label_missing_record_falls_back_to_none_and_keeps_vector() {
        // RUSTSEC-sourced record: database_specific.severity is null.
        let page = parse(
            include_bytes!("../tests/fixtures/osv_smallvec_label_missing.json"),
            "smallvec",
            Ecosystem::CratesIo,
        );
        assert_eq!(page.vulnerabilities.len(), 1);
        let v = &page.vulnerabilities[0];
        assert_eq!(v.id, "RUSTSEC-2021-0003");
        assert_eq!(v.severity, None); // fall through in priority (Step 6)
        assert!(v.cvss_vector.is_some());
        // Both ranges' fixed events, in order.
        assert_eq!(
            v.fixed_versions,
            vec!["0.6.14".to_string(), "1.6.1".to_string()]
        );
        assert!(v.aliases.contains(&"CVE-2021-25900".to_string()));
    }

    #[test]
    fn ghsa_without_cve_alias_has_only_its_own_id_for_kev() {
        let page = parse(
            include_bytes!("../tests/fixtures/osv_ghsa_no_cve_alias.json"),
            "lodash",
            Ecosystem::Npm,
        );
        let v = &page.vulnerabilities[0];
        assert_eq!(v.id, "GHSA-29mw-wpgm-hmr9");
        assert!(v.aliases.is_empty());
    }

    #[test]
    fn withdrawn_records_are_skipped_and_counted() {
        let page = parse(
            include_bytes!("../tests/fixtures/osv_withdrawn.json"),
            "lodash",
            Ecosystem::Npm,
        );
        assert!(page.vulnerabilities.is_empty());
        assert_eq!(page.skipped, 1);
    }

    #[test]
    fn record_without_fixed_event_has_no_fix() {
        let page = parse(
            include_bytes!("../tests/fixtures/osv_no_fixed.json"),
            "lodash",
            Ecosystem::Npm,
        );
        let v = &page.vulnerabilities[0];
        assert!(v.fixed_versions.is_empty());
        assert!(!v.has_fix());
    }

    #[test]
    fn empty_object_response_is_zero_vulns_not_an_error() {
        // OSV answers a clean/nonexistent package with exactly "{}".
        let page = parse(
            include_bytes!("../tests/fixtures/osv_empty.json"),
            "lodash",
            Ecosystem::Npm,
        );
        assert!(page.vulnerabilities.is_empty());
        assert_eq!(page.next_page_token, None);
    }

    #[test]
    fn next_page_token_is_exposed_for_pagination() {
        let json = br#"{"vulns": [], "next_page_token": "tok123"}"#;
        let page = parse_osv_response(json, "lodash", Ecosystem::Npm).expect("parses");
        assert_eq!(page.next_page_token.as_deref(), Some("tok123"));
    }

    #[test]
    fn pagination_follows_token_under_limit_and_stops_on_empty_token() {
        // Under the limit: token passes through (follow next page).
        assert_eq!(
            advance_pagination(1, Some("tok".to_string())),
            Ok(Some("tok".to_string()))
        );
        // No token / empty token: done, not an error.
        assert_eq!(advance_pagination(1, None), Ok(None));
        assert_eq!(advance_pagination(1, Some(String::new())), Ok(None));
        assert_eq!(advance_pagination(MAX_PAGES, None), Ok(None));
        assert_eq!(advance_pagination(MAX_PAGES, Some(String::new())), Ok(None));
    }

    #[test]
    fn pagination_at_limit_with_more_results_is_an_error_not_a_partial_scan() {
        // VW-03: a token still remaining at the hard limit means OSV has
        // more pages we did not fetch. Returning Ok(partial) would let the
        // caller mark unfetched matches Fixed, so this must be Err — the
        // caller then treats the whole query as failed and touches nothing.
        for pages in [MAX_PAGES, MAX_PAGES + 5] {
            let err = advance_pagination(pages, Some("tok".to_string())).unwrap_err();
            assert!(
                matches!(err, AppError::Network(_)),
                "pages={pages} got: {err:?}"
            );
            assert!(
                err.to_string().contains("pagination"),
                "pages={pages} got: {err:?}"
            );
        }
    }

    #[test]
    fn aggregate_page_cap_rejects_a_multi_page_result_without_partial_scan() {
        // Two full pages fit exactly under the aggregate cap...
        let mut total = 0;
        assert!(add_page_bytes(&mut total, MAX_OSV_PAGE_BYTES).is_ok());
        assert!(add_page_bytes(&mut total, MAX_OSV_PAGE_BYTES).is_ok());
        assert_eq!(total, MAX_OSV_TOTAL_BYTES);
        // ...but one more byte is Err: the caller treats the query as
        // failed and touches no matches (same path as pagination truncation).
        assert!(matches!(
            add_page_bytes(&mut total, 1),
            Err(AppError::Network(_))
        ));
    }

    #[test]
    fn malformed_json_is_parse_error_not_panic() {
        for bad in [&b"not json"[..], &b"[]"[..], &b"{\"vulns\": 42}"[..]] {
            let err = parse_osv_response(bad, "lodash", Ecosystem::Npm).unwrap_err();
            assert!(
                matches!(err, AppError::Parse(_)),
                "got: {err:?} for {bad:?}"
            );
        }
    }

    #[test]
    fn aliases_drop_empty_whitespace_and_own_id() {
        // VW-06: empty/whitespace aliases must join no groups, and the
        // record's own id is stored as the PK, not duplicated as an alias.
        let json = br#"{"vulns": [{"id": "GHSA-x", "aliases": ["GHSA-x", "", "  ", "CVE-2026-1", "CVE-2026-1"]}]}"#;
        let page = parse_osv_response(json, "lodash", Ecosystem::Npm).expect("parses");
        assert_eq!(
            page.vulnerabilities[0].aliases,
            vec!["CVE-2026-1".to_string()]
        );
    }

    #[test]
    fn fixed_versions_drop_empty_and_comma_joined_values() {
        // VW-06: "" is not a fix, and "1.0, 2.0" cannot round-trip through
        // the ", "-joined storage format — both are dropped, so has_fix
        // must be false here.
        let json = br#"{"vulns": [{"id": "GHSA-x", "affected": [{"package": {"name": "lodash", "ecosystem": "npm"}, "ranges": [{"events": [{"fixed": "1.0, 2.0"}, {"fixed": ""}]}]}]}]}"#;
        let page = parse_osv_response(json, "lodash", Ecosystem::Npm).expect("parses");
        let v = &page.vulnerabilities[0];
        assert!(v.fixed_versions.is_empty(), "got {:?}", v.fixed_versions);
        assert!(!v.has_fix());
    }

    #[tokio::test]
    async fn has_fix_agrees_between_memory_and_storage_roundtrip() {
        // VW-06: whatever has_fix() says in memory must still hold after
        // the ", "-join/split storage round-trip. A lone "" fixed version
        // used to flip true (in memory) -> false (after reload).
        let json = br#"{"vulns": [{"id": "GHSA-x", "affected": [{"package": {"name": "lodash", "ecosystem": "npm"}, "ranges": [{"events": [{"fixed": ""}, {"fixed": "1.0, 2.0"}]}]}]}]}"#;
        let page = parse_osv_response(json, "lodash", Ecosystem::Npm).expect("parses");
        let parsed = page.vulnerabilities[0].clone();
        assert!(
            !parsed.has_fix(),
            "parsed has_fix must be false after normalization"
        );

        let pool = crate::db::connect("sqlite::memory:", 1)
            .await
            .expect("connect");
        crate::db::migrate(&pool).await.expect("migrate");
        crate::db::upsert_vulnerability(&pool, &parsed)
            .await
            .expect("upsert");
        let stored = crate::db::get_vulnerability(&pool, "GHSA-x")
            .await
            .expect("get")
            .expect("stored");
        assert_eq!(stored.has_fix(), parsed.has_fix());
        assert!(
            stored.fixed_versions.is_empty(),
            "got {:?}",
            stored.fixed_versions
        );
    }

    #[test]
    fn summary_falls_back_to_details_and_is_capped() {
        // No summary key: details becomes the summary.
        let json = br#"{"vulns": [{"id": "GHSA-x", "details": "details text here"}]}"#;
        let page = parse_osv_response(json, "lodash", Ecosystem::Npm).expect("parses");
        assert_eq!(page.vulnerabilities[0].summary, "details text here");

        // Overlong summary: truncated at the cap, on a char boundary.
        let long = format!(
            "{{\"vulns\": [{{\"id\": \"GHSA-x\", \"summary\": \"{}\"}}]}}",
            "a".repeat(600)
        );
        let page = parse_osv_response(long.as_bytes(), "lodash", Ecosystem::Npm).expect("parses");
        assert_eq!(
            page.vulnerabilities[0].summary.chars().count(),
            MAX_SUMMARY_LEN
        );
    }

    /// Manual/live check against https://api.osv.dev (never in CI):
    ///   cargo test -p vulnwatch-core -- --ignored live --nocapture
    #[tokio::test]
    #[ignore = "live network test; run with: cargo test -- --ignored live"]
    async fn live_query_lodash() {
        let client = crate::kev::http_client().expect("client");
        let vulns = query_osv(&client, "lodash", Ecosystem::Npm, "4.17.20")
            .await
            .expect("live query");
        assert!(!vulns.is_empty(), "expected known lodash vulns");
        for v in &vulns {
            println!(
                "{} severity={:?} vector={:?} fixed={:?} aliases={:?}",
                v.id, v.severity, v.cvss_vector, v.fixed_versions, v.aliases
            );
        }
    }
}
