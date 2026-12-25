-- +goose Up

-- When backup.sh has made a backup, so that the doctor notices when it doesn't any more.
CREATE TABLE backups (
    org_id  text        NOT NULL REFERENCES organizations,
    made_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, made_at)
);
GRANT SELECT ON backups TO panoptes_app;

-- +goose Down
DROP TABLE backups;
