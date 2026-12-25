-- +goose Up
-- Whether anything of a run was about an address that was really looked at. If a worker could reach
-- none of them, the job is done, but nobody has seen the device.
ALTER TABLE enrichment_runs ADD COLUMN looked boolean NOT NULL DEFAULT true;
ALTER TABLE enrichment_runs ALTER COLUMN looked SET DEFAULT false;

-- +goose Down
ALTER TABLE enrichment_runs DROP COLUMN looked;
