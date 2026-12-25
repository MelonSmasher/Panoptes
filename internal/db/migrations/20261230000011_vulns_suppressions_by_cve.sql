-- +goose Up

-- Whether somebody has suppressed a CVE on a device is asked for each match: by the search index, the
-- pages and the trends. Without this, each time went through all of them.
CREATE INDEX vuln_suppressions_cve ON vuln_suppressions (org_id, cve_id) WHERE ended_at IS NULL;

-- +goose Down
DROP INDEX vuln_suppressions_cve;
