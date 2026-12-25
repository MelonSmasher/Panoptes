-- +goose Up

-- When this installation was restored from a backup. restore.sh writes it, once everything is running
-- again. The notifier then sends something through every channel: that shows whether they still work.
CREATE TABLE restores (
    org_id      text        NOT NULL REFERENCES organizations,
    restored_at timestamptz NOT NULL,
    backup_from timestamptz NOT NULL,
    -- NULL: the notifier hasn't seen it yet.
    told_at     timestamptz,
    PRIMARY KEY (org_id, restored_at)
);
GRANT SELECT, UPDATE (told_at) ON restores TO panoptes_app;

-- +goose Down
DROP TABLE restores;
