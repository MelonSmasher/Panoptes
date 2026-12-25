-- +goose Up

-- What each polled device was made of, one row for each time that it turned out to be other hardware: somebody has
-- put another switch where the old one was. It's the device's own word. internal/ingest/hardware compares them.
CREATE TABLE infrastructure_hardware (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    first_at                 timestamptz NOT NULL, -- the first and the last reading of it
    last_at                  timestamptz NOT NULL,
    -- The serial numbers of its chassis, and the MACs of its physical ports.
    serial_numbers           text[]      NOT NULL DEFAULT '{}',
    port_macs                macaddr[]   NOT NULL DEFAULT '{}',
    -- The SNMPv3 engine that signed the last reading, how often it has started, and when. It never says that two are the
    -- same: it comes with the configuration. NULL: it was read without one.
    engine_id                bytea,
    engine_boots             bigint,
    engine_started_at        timestamptz,
    -- Since when readings contradict this, without being clearly of another device. NULL: they don't.
    unclear_since            timestamptz,
    PRIMARY KEY (org_id, infrastructure_device_id, first_at),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE,
    CHECK (first_at <= last_at)
) WITH (fillfactor = 70);

GRANT SELECT, INSERT, UPDATE, DELETE ON infrastructure_hardware TO panoptes_app;

-- +goose Down
DROP TABLE infrastructure_hardware;
