-- +goose Up

-- By which rules an organization's devices were last compared with the CVEs. When a new version has
-- others, all of its devices are compared again. No row: by rules from before there was this table.
CREATE TABLE vuln_rules (
    org_id text PRIMARY KEY REFERENCES organizations,
    rules  text NOT NULL
);
GRANT SELECT, INSERT, UPDATE ON vuln_rules TO panoptes_app;

-- +goose Down
DROP TABLE vuln_rules;
