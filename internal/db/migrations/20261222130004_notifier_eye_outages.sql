-- +goose Up

-- When eyes weren't heard from for so long that people were told. The notifier writes it.
CREATE TABLE eye_outages (
    org_id        text        NOT NULL,
    eye_id        text        NOT NULL,
    last_heard_at timestamptz NOT NULL,
    declared_at   timestamptz NOT NULL,
    -- NULL: it's still offline.
    ended_at      timestamptz,
    PRIMARY KEY (org_id, eye_id, declared_at),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes,
    CHECK (ended_at >= declared_at)
);
-- Of several notifiers, only one gets to tell.
CREATE UNIQUE INDEX eye_outages_open ON eye_outages (org_id, eye_id) WHERE ended_at IS NULL;

GRANT SELECT, INSERT, UPDATE (ended_at), DELETE ON eye_outages TO panoptes_app;

-- +goose Down
DROP TABLE eye_outages;
