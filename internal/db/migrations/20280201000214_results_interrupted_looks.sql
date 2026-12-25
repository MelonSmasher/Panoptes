-- A run of a job that ended because its worker was stopped. The worker gave the job back to the message bus, and it's done
-- once more. So the job hasn't ended, and nothing has to be noted about that with the job itself.
--
-- enrichment_jobs.given_back isn't used any more from here on. It stays for now, because the version before reads and
-- writes it.

-- +goose Up
ALTER TABLE enrichment_runs ADD COLUMN given_back boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE enrichment_runs DROP COLUMN given_back;
