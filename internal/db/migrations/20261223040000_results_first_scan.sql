-- +goose Up
-- When the device was last looked at completely. What the first look at a new device finds is told in
-- another way than what's new on one that's known.
ALTER TABLE enrichment_schedule ADD COLUMN complete_at timestamptz;
UPDATE enrichment_schedule SET complete_at = finished_at WHERE outcome = 'complete';

-- +goose Down
ALTER TABLE enrichment_schedule DROP COLUMN complete_at;
