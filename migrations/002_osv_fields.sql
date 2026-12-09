-- Step 5 (OSV client, Option A): real OSV responses carry a severity
-- LABEL (database_specific.severity) and a raw CVSS vector STRING, but
-- never a numeric score. Reshape the columns to match reality:
--   cvss_score (REAL)     -> dropped (no numeric score exists upstream)
--   fixed_version (TEXT)  -> renamed fixed_versions (plural, comma-joined
--                            list of every fixed event for this package)
--   cvss_vector (new)     -> the raw "CVSS:3.1/..." string, display only
-- The `severity` column already exists and now holds the label.
-- (001 is immutable history; schema evolves by appending migrations.)

ALTER TABLE vulnerabilities DROP COLUMN cvss_score;
ALTER TABLE vulnerabilities RENAME COLUMN fixed_version TO fixed_versions;
ALTER TABLE vulnerabilities ADD COLUMN cvss_vector TEXT;
