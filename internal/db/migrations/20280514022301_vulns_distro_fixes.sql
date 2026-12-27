-- Starts from: constraint:vuln_sources.vuln_sources_source_check 07f51e1cb207
-- +goose Up

ALTER TABLE vuln_sources DROP CONSTRAINT vuln_sources_source_check;
ALTER TABLE vuln_sources ADD CONSTRAINT vuln_sources_source_check CHECK (source IN ('nvd', 'kev', 'epss', 'endoflife', 'debian', 'ubuntu'));
INSERT INTO vuln_sources (source) VALUES ('debian'), ('ubuntu');

-- Package-level repair verdicts published by Debian and Ubuntu, filtered to tracked source packages.
CREATE TABLE vuln_distro_fixes (
    distro        text NOT NULL CHECK (distro IN ('debian', 'ubuntu')),
    release       text NOT NULL,
    package       text NOT NULL,
    cve_id        text NOT NULL CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,19}$'),
    status        text NOT NULL CHECK (status IN ('fixed', 'open', 'not_affected', 'ignored')),
    fixed_version text NOT NULL DEFAULT '',
    PRIMARY KEY (distro, release, package, cve_id),
    CHECK ((status = 'fixed') = (fixed_version <> ''))
);
GRANT SELECT ON vuln_distro_fixes TO panoptes_app;
GRANT INSERT, UPDATE, DELETE ON vuln_distro_fixes TO panoptes_vulndata;

-- +goose Down

DROP TABLE vuln_distro_fixes;
DELETE FROM vuln_sources WHERE source IN ('debian', 'ubuntu');
ALTER TABLE vuln_sources DROP CONSTRAINT vuln_sources_source_check;
ALTER TABLE vuln_sources ADD CONSTRAINT vuln_sources_source_check CHECK (source IN ('nvd', 'kev', 'epss', 'endoflife'));
