-- Why a device wasn't asked anything on top of the usual by the last job. People wonder about that.

-- +goose Up
ALTER TABLE enrichment_schedule
    ADD COLUMN withheld    text CHECK (withheld IN ('machine', 'unclassified', 'address', 'ports')), -- NULL: it may be asked
    -- The address that was the reason, if it was one.
    ADD COLUMN withheld_ip inet;

-- +goose Down
ALTER TABLE enrichment_schedule DROP COLUMN withheld, DROP COLUMN withheld_ip;
