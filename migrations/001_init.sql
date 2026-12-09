-- Vuln Watch initial schema.
-- Enums are stored as TEXT (their as_str() values); matches additionally
-- stores priority_rank (INTEGER) so ORDER BY in SQL is correct.

CREATE TABLE assets (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL,
    ecosystem  TEXT NOT NULL,
    version    TEXT NOT NULL,
    notes      TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (name, ecosystem, version)
);

CREATE TABLE vulnerabilities (
    id            TEXT PRIMARY KEY,
    summary       TEXT NOT NULL DEFAULT '',
    published     TEXT,
    modified      TEXT,
    cvss_score    REAL,
    severity      TEXT,
    in_kev        INTEGER NOT NULL DEFAULT 0,
    fixed_version TEXT,
    source        TEXT NOT NULL DEFAULT ''
);

-- Alternate ids for the same vulnerability (CVE <-> GHSA <-> OSV).
-- The KEV check matches on the vuln id OR any alias listed here.
CREATE TABLE vuln_aliases (
    vuln_id TEXT NOT NULL REFERENCES vulnerabilities (id) ON DELETE CASCADE,
    alias   TEXT NOT NULL,
    PRIMARY KEY (vuln_id, alias)
);

CREATE TABLE matches (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id       INTEGER NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    vuln_id        TEXT NOT NULL REFERENCES vulnerabilities (id) ON DELETE CASCADE,
    status         TEXT NOT NULL DEFAULT 'new',
    priority       TEXT NOT NULL,
    priority_rank  INTEGER NOT NULL,
    first_seen     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (asset_id, vuln_id)
);

CREATE TABLE kev_cves (
    cve_id TEXT PRIMARY KEY
);

CREATE INDEX idx_matches_priority_rank ON matches (priority_rank);
CREATE INDEX idx_matches_asset_id ON matches (asset_id);
CREATE INDEX idx_vuln_aliases_alias ON vuln_aliases (alias);
