-- +goose Up

-- These rows change every few minutes, because somebody was seen again. If no index has a
-- column that changes, and there's room left on the page, Postgres updates a row in place.
-- The two indexes below were for finding who's been quiet. That's one look at all open
-- bindings and active devices every two minutes, which costs less than keeping them up.
DROP INDEX bindings_quiet;
DROP INDEX devices_last_seen;
CREATE INDEX devices_status ON devices (org_id, status);
ALTER TABLE devices SET (fillfactor = 70);
ALTER TABLE device_macs SET (fillfactor = 70);
ALTER TABLE device_names SET (fillfactor = 70);
ALTER TABLE bindings SET (fillfactor = 70);
ALTER TABLE forwarding_runs SET (fillfactor = 85);

-- When a switch was read regularly, table by table. While it was, a host that's not in the
-- table is quiet. It's what eye_watches is for the eyes.
CREATE TABLE infrastructure_watches (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    method                   text        NOT NULL, -- such as snmp_fdb
    watched_from             timestamptz NOT NULL,
    watched_until            timestamptz NOT NULL,
    -- How long the last pause between two readings was, which says how long the next one can be.
    pause                    interval,
    PRIMARY KEY (org_id, infrastructure_device_id, method, watched_from),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE,
    CHECK (watched_until >= watched_from)
) WITH (fillfactor = 70);
GRANT SELECT, INSERT, UPDATE, DELETE ON infrastructure_watches TO panoptes_app;

-- +goose Down
DROP TABLE infrastructure_watches;
ALTER TABLE forwarding_runs RESET (fillfactor);
ALTER TABLE bindings RESET (fillfactor);
ALTER TABLE device_names RESET (fillfactor);
ALTER TABLE device_macs RESET (fillfactor);
ALTER TABLE devices RESET (fillfactor);
DROP INDEX devices_status;
CREATE INDEX devices_last_seen ON devices (org_id, status, last_seen);
CREATE INDEX bindings_quiet ON bindings (org_id, last_observed) WHERE closed_at IS NULL;
