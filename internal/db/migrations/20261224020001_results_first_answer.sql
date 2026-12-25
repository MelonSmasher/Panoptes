-- +goose Up
-- A host that answers nothing may be asleep, so the first look at an address waits for an answer. If a
-- week of looks has brought none, that's how the host is, and what opens later is news. This is when the
-- first of those looks ended. NULL: it has answered since, or nobody has looked.
ALTER TABLE enriched_addresses ADD COLUMN silent_since timestamptz;
-- Whether a device has been seen follows from its addresses now.
ALTER TABLE enrichment_runs DROP COLUMN looked;

-- +goose Down
ALTER TABLE enrichment_runs ADD COLUMN looked boolean NOT NULL DEFAULT false;
ALTER TABLE enriched_addresses DROP COLUMN silent_since;
