-- +goose Up
SET LOCAL lock_timeout = '3s';
-- For jobs that are taken back: whose they are in the schedule.
CREATE INDEX enrichment_schedule_job ON enrichment_schedule (org_id, job_id) WHERE job_id IS NOT NULL;

-- +goose Down
SET LOCAL lock_timeout = '3s';
DROP INDEX enrichment_schedule_job;
