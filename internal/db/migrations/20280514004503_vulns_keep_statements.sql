-- +goose Up

-- What vendors have written about the versions that a CVE affects, about any product, as they've written it. What
-- counts is in vendor_configurations, and that can be made again from this when the rules or the list of names change.
ALTER TABLE vuln_cves ADD COLUMN statements jsonb NOT NULL DEFAULT '[]';
ALTER TABLE vuln_nvd_incoming ADD COLUMN statements jsonb NOT NULL DEFAULT '[]';

-- For the source "nvd": the statements are complete if this is the same as as_of. A version of Panoptes from before
-- they were kept only moves as_of, and then everything has to be fetched once more.
ALTER TABLE vuln_sources ADD COLUMN kept_as_of timestamptz;

-- The last CVE whose statements have been read once more. NULL: this load isn't about that, and fetches CVEs.
ALTER TABLE vuln_nvd_load ADD COLUMN read_to text;

-- +goose Down
-- One that reads again would look like one that fetches. And one that fetches would go on after another way up, without the
-- statements that it had fetched by now, and then they'd count as complete.
DELETE FROM vuln_nvd_load;
ALTER TABLE vuln_nvd_load DROP COLUMN read_to;
ALTER TABLE vuln_sources DROP COLUMN kept_as_of;
ALTER TABLE vuln_nvd_incoming DROP COLUMN statements;
ALTER TABLE vuln_cves DROP COLUMN statements;
