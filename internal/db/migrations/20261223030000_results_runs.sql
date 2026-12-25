-- +goose Up
-- What has arrived of each run of a job. The parts of a result can come in any order, and one that
-- can't be applied comes again later. So the end of a run counts only once all of its parts have.
CREATE TABLE enrichment_runs (
    org_id    text     NOT NULL,
    job_id    text     NOT NULL,
    run_id    text     NOT NULL,
    -- The numbers of the parts that have been applied.
    parts     bigint[] NOT NULL DEFAULT '{}',
    -- What the last part said: how many there are with itself, how the job ended, who did it, and
    -- when. NULL: it isn't there yet.
    expected  bigint,
    outcome   integer,
    worker_id text,
    ended_at  timestamptz,
    PRIMARY KEY (org_id, job_id, run_id),
    FOREIGN KEY (org_id, job_id) REFERENCES enrichment_jobs ON DELETE CASCADE,
    CHECK ((expected IS NULL) = (outcome IS NULL) AND (expected IS NULL) = (worker_id IS NULL) AND (expected IS NULL) = (ended_at IS NULL))
);
GRANT SELECT, INSERT, UPDATE ON enrichment_runs TO panoptes_app;

-- +goose Down
DROP TABLE enrichment_runs;
