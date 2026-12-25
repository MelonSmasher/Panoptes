-- +goose Up

-- What vendors say about the versions that a CVE affects, in the form of the NVD's configurations.
-- Only for products that Panoptes can find, and only what can be read without guessing.
ALTER TABLE vuln_cves ADD COLUMN vendor_configurations jsonb NOT NULL DEFAULT '[]';
ALTER TABLE vuln_nvd_incoming ADD COLUMN vendor_configurations jsonb NOT NULL DEFAULT '[]';

-- How the statements of vendors were read for this load. If that changes, everything has to be
-- fetched again. For a load that's complete, it's the version of the source "nvd".
ALTER TABLE vuln_nvd_load ADD COLUMN edition text NOT NULL DEFAULT '';

-- Who says that the version is affected. If one says so and the other doesn't, the caveats have
-- "disputed" in them.
ALTER TABLE vuln_matches ADD COLUMN source text NOT NULL DEFAULT 'nvd' CHECK (source IN ('nvd', 'vendor', 'both'));

-- +goose Down
ALTER TABLE vuln_matches DROP COLUMN source;
ALTER TABLE vuln_nvd_load DROP COLUMN edition;
ALTER TABLE vuln_nvd_incoming DROP COLUMN vendor_configurations;
ALTER TABLE vuln_cves DROP COLUMN vendor_configurations;
