//! Core data types: what an asset is, what a vulnerability is, and how
//! strongly a match demands your attention.

use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::AppError;

/// Input length limits. Enforced on the server in `NewAsset::validate`;
/// the frontend's own checks are only a convenience, never trusted.
pub const MAX_NAME_LEN: usize = 100;
pub const MAX_VERSION_LEN: usize = 64;
pub const MAX_NOTES_LEN: usize = 1000;

/// Software ecosystems OSV.dev knows about. The serde renames are the
/// exact strings OSV expects, so serializing is just using the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Ecosystem {
    #[serde(rename = "PyPI")]
    PyPI,
    #[serde(rename = "npm")]
    Npm,
    #[serde(rename = "crates.io")]
    CratesIo,
    #[serde(rename = "Go")]
    Go,
}

impl Ecosystem {
    /// The exact OSV/DB string for this ecosystem.
    pub fn as_str(&self) -> &'static str {
        match self {
            Ecosystem::PyPI => "PyPI",
            Ecosystem::Npm => "npm",
            Ecosystem::CratesIo => "crates.io",
            Ecosystem::Go => "Go",
        }
    }
}

impl FromStr for Ecosystem {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "PyPI" => Ok(Ecosystem::PyPI),
            "npm" => Ok(Ecosystem::Npm),
            "crates.io" => Ok(Ecosystem::CratesIo),
            "Go" => Ok(Ecosystem::Go),
            other => Err(AppError::Validation(format!(
                "unknown ecosystem '{other}' (expected one of: PyPI, npm, crates.io, Go)"
            ))),
        }
    }
}

/// How urgently a match needs attention.
///
/// Declaration order IS sort order: derived `Ord` compares variants by
/// their position here, so `Critical < High < UpdateNow < Low` and a
/// plain `.sort()` puts the worst first. Do not reorder casually.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Priority {
    Critical,
    High,
    UpdateNow,
    Low,
}

impl Priority {
    /// Numeric rank stored in the DB (`matches.priority_rank`) so SQL
    /// `ORDER BY priority_rank` sorts Critical first. Lower = more urgent;
    /// mirrors the enum's `Ord` order above — keep the two in sync.
    pub fn rank(&self) -> i32 {
        match self {
            Priority::Critical => 0,
            Priority::High => 1,
            Priority::UpdateNow => 2,
            Priority::Low => 3,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Priority::Critical => "Critical",
            Priority::High => "High",
            Priority::UpdateNow => "UpdateNow",
            Priority::Low => "Low",
        }
    }
}

impl FromStr for Priority {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "Critical" => Ok(Priority::Critical),
            "High" => Ok(Priority::High),
            "UpdateNow" => Ok(Priority::UpdateNow),
            "Low" => Ok(Priority::Low),
            other => Err(AppError::Validation(format!("unknown priority '{other}'"))),
        }
    }
}

/// Where a match is in its lifecycle. `Fixed` is set by re-sync when a
/// vulnerability no longer appears in OSV results for its asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MatchStatus {
    #[serde(rename = "new")]
    New,
    #[serde(rename = "acknowledged")]
    Acknowledged,
    #[serde(rename = "ignored")]
    Ignored,
    #[serde(rename = "fixed")]
    Fixed,
}

impl MatchStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            MatchStatus::New => "new",
            MatchStatus::Acknowledged => "acknowledged",
            MatchStatus::Ignored => "ignored",
            MatchStatus::Fixed => "fixed",
        }
    }
}

impl FromStr for MatchStatus {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "new" => Ok(MatchStatus::New),
            "acknowledged" => Ok(MatchStatus::Acknowledged),
            "ignored" => Ok(MatchStatus::Ignored),
            "fixed" => Ok(MatchStatus::Fixed),
            other => Err(AppError::Validation(format!(
                "unknown match status '{other}'"
            ))),
        }
    }
}

/// A piece of software on the watchlist, as stored in the database.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Asset {
    pub id: i64,
    pub name: String,
    pub ecosystem: Ecosystem,
    pub version: String,
    pub notes: String,
    pub created_at: DateTime<Utc>,
}

/// User input for creating/updating an asset. Separate from `Asset` so
/// callers can never smuggle in an `id` or `created_at` of their choosing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NewAsset {
    pub name: String,
    pub ecosystem: Ecosystem,
    pub version: String,
    pub notes: String,
}

impl NewAsset {
    /// Reject anything malformed before it reaches the DB or a feed.
    /// Checks: non-empty name/version, length caps, sane characters.
    pub fn validate(&self) -> Result<(), AppError> {
        // Name: a package/module name is alphanumeric plus a few
        // punctuation marks (npm scopes "@a/b", Go paths "a/b/c").
        let name = self.name.trim();
        if name.is_empty() {
            return Err(AppError::Validation("name must not be empty".to_string()));
        }
        if name.chars().count() > MAX_NAME_LEN {
            return Err(AppError::Validation(format!(
                "name is longer than {MAX_NAME_LEN} characters"
            )));
        }
        if !only_allowed(name, "-_./@") {
            return Err(AppError::Validation(format!(
                "name '{name}' contains invalid characters"
            )));
        }

        // Version: an exact version only (Phase 1). Letters/digits plus
        // ". - _ + !" (the "!" allows PEP 440 epochs like "2!1.0").
        // Spaces and ">=" constraints are rejected on purpose: OSV does
        // the real version matching, we just need one concrete version.
        let version = self.version.trim();
        if version.is_empty() {
            return Err(AppError::Validation(
                "version must not be empty".to_string(),
            ));
        }
        if version.chars().count() > MAX_VERSION_LEN {
            return Err(AppError::Validation(format!(
                "version is longer than {MAX_VERSION_LEN} characters"
            )));
        }
        if !only_allowed(version, ".-_+!") {
            return Err(AppError::Validation(format!(
                "version '{version}' contains invalid characters"
            )));
        }

        // Notes: free text, but capped, and no control characters except
        // newline/tab (keeps logs and the DB free of terminal escapes).
        if self.notes.chars().count() > MAX_NOTES_LEN {
            return Err(AppError::Validation(format!(
                "notes are longer than {MAX_NOTES_LEN} characters"
            )));
        }
        if self
            .notes
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            return Err(AppError::Validation(
                "notes contain control characters".to_string(),
            ));
        }

        Ok(())
    }
}

/// True if every char is alphanumeric or in the `extra` allow-list.
/// One tiny helper instead of repeating the loop per field.
fn only_allowed(s: &str, extra: &str) -> bool {
    s.chars().all(|c| c.is_alphanumeric() || extra.contains(c))
}

/// A vulnerability as returned by a feed, normalized into our shape.
/// Fields a feed may omit are `Option` — absence is data, not an error.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Vulnerability {
    /// Feed's own id: a CVE id, GHSA id, or OSV id.
    pub id: String,
    pub summary: String,
    pub published: Option<DateTime<Utc>>,
    pub modified: Option<DateTime<Utc>>,
    /// Feed's severity label ("LOW"/"MODERATE"/"HIGH"/"CRITICAL") from
    /// `database_specific.severity` — Option A (Step 5, verified against
    /// real OSV responses). `None` when the source record has no label
    /// (e.g. PYSEC/RUSTSEC records), in which case priority falls through
    /// to the next rule. OSV never returns a numeric CVSS score, only the
    /// vector string below, so there is deliberately no numeric field.
    pub severity: Option<String>,
    /// Raw CVSS vector string (e.g. "CVSS:3.1/AV:N/..."), for display
    /// only — we never compute a score from it (Option A: no CVSS crate).
    pub cvss_vector: Option<String>,
    pub in_kev: bool,
    /// Every `fixed` version from `affected[]` entries matching this
    /// package, as an informational list (display + "has a fix" check).
    /// Stored in the DB as one comma-joined string.
    pub fixed_versions: Vec<String>,
    /// Where this came from: "osv", "kev", ...
    pub source: String,
    /// Other ids for the same issue (CVE <-> GHSA <-> OSV). The KEV check
    /// matches against the id itself OR any alias in this list.
    pub aliases: Vec<String>,
}

impl Vulnerability {
    /// True when any matching `affected[]` entry listed a fixed version.
    /// Derived from `fixed_versions` so the two can never disagree.
    pub fn has_fix(&self) -> bool {
        !self.fixed_versions.is_empty()
    }
}

/// One (asset, vulnerability) pairing — the alert the dashboard shows.
/// The database enforces `UNIQUE(asset_id, vuln_id)`: no duplicate alerts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Match {
    pub id: i64,
    pub asset_id: i64,
    pub vuln_id: String,
    pub status: MatchStatus,
    pub priority: Priority,
    pub first_seen: DateTime<Utc>,
}

/// One match joined with its asset and vulnerability — the shape the
/// dashboard (Step 8) renders. `db::list_matches` builds these with
/// JOINs and no per-row queries (the N+1 pattern): the match/asset/
/// vulnerability fields come from one joined query, aliases from one
/// bulk query, both inside a single read transaction so a page of
/// alerts is one consistent snapshot however long it is. The flat
/// fields mirror `Match` (kept for the match's own id/status/priority)
/// and the nested structs carry everything a row needs for display.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatchDetail {
    pub id: i64,
    pub asset_id: i64,
    pub vuln_id: String,
    pub status: MatchStatus,
    pub priority: Priority,
    pub first_seen: DateTime<Utc>,
    pub asset: Asset,
    pub vulnerability: Vulnerability,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_asset(name: &str, version: &str) -> NewAsset {
        NewAsset {
            name: name.to_string(),
            ecosystem: Ecosystem::Go,
            version: version.to_string(),
            notes: String::new(),
        }
    }

    #[test]
    fn ecosystem_from_str_accepts_exact_osv_names() {
        assert_eq!("PyPI".parse(), Ok(Ecosystem::PyPI));
        assert_eq!("npm".parse(), Ok(Ecosystem::Npm));
        assert_eq!("crates.io".parse(), Ok(Ecosystem::CratesIo));
        assert_eq!("Go".parse(), Ok(Ecosystem::Go));
    }

    #[test]
    fn ecosystem_from_str_rejects_anything_else() {
        assert!("pypi".parse::<Ecosystem>().is_err()); // wrong case
        assert!("NPM".parse::<Ecosystem>().is_err());
        assert!("maven".parse::<Ecosystem>().is_err()); // not supported yet
        assert!("".parse::<Ecosystem>().is_err());
    }

    #[test]
    fn ecosystem_serializes_to_exact_osv_name() {
        assert_eq!(serde_json::to_string(&Ecosystem::PyPI).unwrap(), "\"PyPI\"");
        assert_eq!(
            serde_json::to_string(&Ecosystem::CratesIo).unwrap(),
            "\"crates.io\""
        );
        assert_eq!(serde_json::to_string(&Ecosystem::Npm).unwrap(), "\"npm\"");
        assert_eq!(serde_json::to_string(&Ecosystem::Go).unwrap(), "\"Go\"");
    }

    #[test]
    fn valid_new_assets_pass_validation() {
        // Go module path, npm scoped package, crates.io name: all legit.
        assert!(new_asset("github.com/foo/bar", "v1.2.3").validate().is_ok());
        assert!(new_asset("@scope/pkg", "1.0.0-beta.1").validate().is_ok());
        assert!(new_asset("serde_json", "1.0.157").validate().is_ok());
        assert!(new_asset("@types/node", "1.0.0").validate().is_ok());
        assert!(new_asset("golang.org/x/crypto", "v0.31.0")
            .validate()
            .is_ok());
        let mut with_notes = new_asset("requests", "2.32.0");
        with_notes.notes = "used by the scraper script".to_string();
        assert!(with_notes.validate().is_ok());
        // F-01: surrounding whitespace on the version is trimmed before
        // validation, exactly like the name (and like what db.rs stores).
        assert!(new_asset("serde", "  1.0.0  ").validate().is_ok());
    }

    #[test]
    fn empty_name_or_version_is_rejected() {
        assert!(new_asset("", "1.0.0").validate().is_err());
        assert!(new_asset("   ", "1.0.0").validate().is_err()); // whitespace only
        assert!(new_asset("serde", "").validate().is_err());
    }

    #[test]
    fn overlong_fields_are_rejected() {
        assert!(new_asset(&"a".repeat(MAX_NAME_LEN + 1), "1.0.0")
            .validate()
            .is_err());
        assert!(new_asset("serde", &"1".repeat(MAX_VERSION_LEN + 1))
            .validate()
            .is_err());
        let mut long_notes = new_asset("serde", "1.0.0");
        long_notes.notes = "x".repeat(MAX_NOTES_LEN + 1);
        assert!(long_notes.validate().is_err());
    }

    #[test]
    fn bad_characters_are_rejected() {
        // Injection-flavored and otherwise malformed input never validates.
        assert!(new_asset("evil; DROP TABLE assets", "1.0.0")
            .validate()
            .is_err());
        assert!(new_asset("serde", "1.0.0; rm -rf /").validate().is_err());
        assert!(new_asset("serde", "1.0 0").validate().is_err()); // space in version
        assert!(new_asset("serde>=1.0", "1.0.0").validate().is_err()); // constraint, not a version
    }

    #[test]
    fn priority_sorts_critical_first() {
        assert!(Priority::Critical < Priority::High);
        assert!(Priority::High < Priority::UpdateNow);
        assert!(Priority::UpdateNow < Priority::Low);

        let mut priorities = vec![
            Priority::Low,
            Priority::UpdateNow,
            Priority::Critical,
            Priority::High,
        ];
        priorities.sort();
        assert_eq!(
            priorities,
            vec![
                Priority::Critical,
                Priority::High,
                Priority::UpdateNow,
                Priority::Low
            ]
        );
    }

    #[test]
    fn priority_rank_increases_as_urgency_drops() {
        assert!(Priority::Critical.rank() < Priority::High.rank());
        assert!(Priority::High.rank() < Priority::UpdateNow.rank());
        assert!(Priority::UpdateNow.rank() < Priority::Low.rank());
    }

    #[test]
    fn priority_and_status_parse_from_stored_strings() {
        assert_eq!("Critical".parse(), Ok(Priority::Critical));
        assert_eq!("UpdateNow".parse(), Ok(Priority::UpdateNow));
        assert_eq!("fixed".parse(), Ok(MatchStatus::Fixed));
        assert_eq!("acknowledged".parse(), Ok(MatchStatus::Acknowledged));
        assert!("urgent".parse::<Priority>().is_err());
        assert!("pending".parse::<MatchStatus>().is_err());
    }
}
