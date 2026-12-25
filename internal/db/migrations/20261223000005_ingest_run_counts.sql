-- +goose Up

-- How many runs an eye has had, for each method and target, and for each SNMP context of a device,
-- in the hour in which they started. Over a limit that no honest eye reaches, a run's evidence
-- still counts, but its row isn't kept. The method "gap" counts gaps, by when they arrived.
CREATE TABLE collection_run_counts (
    org_id   text        NOT NULL,
    eye_id   text        NOT NULL,
    method   text        NOT NULL,
    target   text        NOT NULL,
    hour     timestamptz NOT NULL,
    n        integer     NOT NULL,
    received timestamptz NOT NULL, -- the last one, by the message bus
    PRIMARY KEY (org_id, eye_id, method, target, hour),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);
CREATE INDEX collection_run_counts_received ON collection_run_counts (org_id, received);
GRANT SELECT, INSERT, UPDATE, DELETE ON collection_run_counts TO panoptes_app;

-- +goose Down
DROP TABLE collection_run_counts;
