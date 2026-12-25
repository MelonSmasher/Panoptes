-- Which screens and cameras the worker of a run has begun to look at, as its last result says. What a job allowed and nobody began
-- doesn't use up the one look a day. NULL: nobody has said it, or a server from before this took the result, and all count as begun.

-- +goose Up
ALTER TABLE enrichment_runs ADD COLUMN begun_screens integer[], ADD COLUMN begun_cameras integer[];
CREATE INDEX picture_issues ON enrichment_jobs (org_id, issued_at) WHERE screen_ports IS NOT NULL OR camera_ports IS NOT NULL;

-- +goose Down
DROP INDEX picture_issues;
ALTER TABLE enrichment_runs DROP COLUMN begun_screens, DROP COLUMN begun_cameras;
