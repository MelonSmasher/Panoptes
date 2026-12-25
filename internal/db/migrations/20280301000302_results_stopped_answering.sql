-- Devices that stopped answering in the middle of a scan. Either they can't cope with one, or they went to sleep, or
-- something shuts the worker out.

-- +goose Up
ALTER TABLE enrichment_runs ADD COLUMN stopped boolean NOT NULL DEFAULT false;
ALTER TABLE enrichment_schedule
    -- When that was last, and in how many scans in a row.
    ADD COLUMN stopped_at    timestamptz,
    ADD COLUMN stopped_looks integer NOT NULL DEFAULT 0 CHECK (stopped_looks >= 0);

-- +goose Down
ALTER TABLE enrichment_schedule DROP COLUMN stopped_looks, DROP COLUMN stopped_at;
ALTER TABLE enrichment_runs DROP COLUMN stopped;
