-- +goose Up
-- When the first complete look at a device ended. It's set once: what the first scan of a new device
-- finds is told in another way than what's new on one that's known.
ALTER TABLE enrichment_schedule RENAME COLUMN complete_at TO first_complete_at;
-- How many looks in a row have found out less about a service than what's known. The details are kept
-- once, and after that they go.
ALTER TABLE active_services ADD COLUMN kept_looks integer NOT NULL DEFAULT 0 CHECK (kept_looks >= 0);
-- Whether a part of the run couldn't be used. It counts as arrived, or the job would never end, but
-- the job isn't complete.
ALTER TABLE enrichment_runs ADD COLUMN spoiled boolean NOT NULL DEFAULT false;

-- +goose Down
-- The way down from results_filtered puts back a rule that doesn't know this reason.
UPDATE active_service_history SET end_reason = 'closed' WHERE end_reason = 'filtered';
ALTER TABLE enrichment_runs DROP COLUMN spoiled;
ALTER TABLE active_services DROP COLUMN kept_looks;
ALTER TABLE enrichment_schedule RENAME COLUMN first_complete_at TO complete_at;
