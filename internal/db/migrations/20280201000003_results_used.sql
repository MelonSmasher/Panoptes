-- Whether an address that a scan looked at still was the device's when the result came. If none was, nothing is known
-- of the device, and the scan isn't complete.

-- +goose Up
ALTER TABLE enrichment_runs ADD COLUMN used boolean NOT NULL DEFAULT false;
UPDATE enrichment_runs SET used = true;

-- +goose Down
ALTER TABLE enrichment_runs DROP COLUMN used;
