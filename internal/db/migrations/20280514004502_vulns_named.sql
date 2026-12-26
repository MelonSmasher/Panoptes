-- +goose Up

-- Products that somebody says have a CVE, without versions that anybody can compare. The page of a device that has
-- one asks for them, and nothing is written for the device itself. It's public, like vuln_cve_products.
CREATE TABLE vuln_cve_named (
    vendor  text NOT NULL,
    product text NOT NULL,
    cve_id  text NOT NULL REFERENCES vuln_cves ON DELETE CASCADE,
    says    text NOT NULL, -- about the versions, in the words of whoever gave out the ID
    PRIMARY KEY (vendor, product, cve_id)
);
CREATE INDEX vuln_cve_named_cve ON vuln_cve_named (cve_id);
ALTER TABLE vuln_nvd_incoming ADD COLUMN named jsonb NOT NULL DEFAULT '[]';
GRANT SELECT ON vuln_cve_named TO panoptes_app;
GRANT INSERT, UPDATE, DELETE ON vuln_cve_named TO panoptes_vulndata;
-- The names are only in what's fetched from now on. So everything is fetched once more, even if somebody was here before
-- and has gone back, or a newer bundle was imported by a version that didn't know of them. The old data counts until then.
UPDATE vuln_sources SET version = '' WHERE source = 'nvd';
DELETE FROM vuln_nvd_load;

-- +goose Down
ALTER TABLE vuln_nvd_incoming DROP COLUMN named;
DROP TABLE vuln_cve_named;
