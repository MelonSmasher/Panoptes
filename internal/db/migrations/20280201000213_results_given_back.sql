-- A job that a worker gave back to the message bus when it was stopped. It has ended for now, but the same worker or
-- another one is about to do it once more, and that takes up one of the workers' places.

-- +goose Up
ALTER TABLE enrichment_jobs ADD COLUMN given_back boolean NOT NULL DEFAULT false;
DROP INDEX enrichment_jobs_out;
CREATE INDEX enrichment_jobs_out ON enrichment_jobs (org_id, address_space_id) WHERE finished_at IS NULL OR given_back;

-- +goose Down
DROP INDEX enrichment_jobs_out;
CREATE INDEX enrichment_jobs_out ON enrichment_jobs (org_id, address_space_id) WHERE finished_at IS NULL;
ALTER TABLE enrichment_jobs DROP COLUMN given_back;
