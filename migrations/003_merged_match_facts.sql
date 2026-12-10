-- Merged facts per match, for display. A match is deduplicated from one or
-- more feed records; its priority is computed from the merged facts, but the
-- row used to show only the representative record's data (so a match could
-- read "Update Now" while displaying "No fix listed").
ALTER TABLE matches ADD COLUMN in_kev INTEGER NOT NULL DEFAULT 0;
ALTER TABLE matches ADD COLUMN severity TEXT;
ALTER TABLE matches ADD COLUMN fixed_versions TEXT NOT NULL DEFAULT '';

-- Backfill existing rows from their representative vulnerability so nothing
-- changes visually until the next sync recomputes the true merged facts.
UPDATE matches SET
    in_kev = COALESCE(
        (SELECT v.in_kev FROM vulnerabilities v WHERE v.id = matches.vuln_id), 0),
    severity =
        (SELECT v.severity FROM vulnerabilities v WHERE v.id = matches.vuln_id),
    fixed_versions = COALESCE(
        (SELECT v.fixed_versions FROM vulnerabilities v WHERE v.id = matches.vuln_id), '');
