-- New devices are scanned before all others, within limits, and nothing but them gets the last free place of the
-- workers.

-- +goose Up
ALTER TABLE enrichment_schedule
    -- It's a new device that has never been scanned, and it goes before the others. NULL: nobody has looked yet
    -- whether that's so.
    ADD COLUMN goes_first boolean;
UPDATE enrichment_schedule s SET goes_first = false
    WHERE EXISTS (SELECT 1 FROM enrichment_schedule o WHERE o.org_id = s.org_id AND o.device_id = s.device_id AND (o.first_complete_at IS NOT NULL OR o.outcome <> 'refused'));
CREATE INDEX enrichment_schedule_unsorted ON enrichment_schedule (org_id, due_at) WHERE goes_first IS NULL;
CREATE INDEX enrichment_schedule_first ON enrichment_schedule (org_id, address_space_id, due_at) WHERE goes_first;

ALTER TABLE enrichment_jobs
    -- It was issued for a new device that goes first.
    ADD COLUMN goes_first boolean NOT NULL DEFAULT false,
    -- It was issued because no other device had been due for longer, whatever else there was.
    ADD COLUMN by_age     boolean NOT NULL DEFAULT false,
    -- When it counts as lost, if nothing has been heard of it by then. NULL: once nobody may start it any more, for
    -- jobs from before there was this.
    ADD COLUMN lost_at    timestamptz;
CREATE INDEX enrichment_jobs_out ON enrichment_jobs (org_id, address_space_id) WHERE finished_at IS NULL;
DROP INDEX enrichment_jobs_waiting;
CREATE INDEX enrichment_jobs_latest ON enrichment_jobs (org_id, issued_at DESC, job_id DESC);

-- How many more new devices may go first, for each network, and for the whole organization with an empty address
-- space. All of them fill up again over time.
CREATE TABLE first_scan_allowances (
    org_id           text             NOT NULL REFERENCES organizations,
    address_space_id text             NOT NULL,
    network          cidr             NOT NULL,
    left_now         double precision NOT NULL,
    -- The ones that don't count towards the organization's.
    left_free        double precision NOT NULL DEFAULT 0,
    -- Runs out if new devices keep coming for hours, however slowly.
    left_steady      double precision NOT NULL DEFAULT 0,
    at               timestamptz      NOT NULL,
    -- When people were told that one of them has run out. NULL: they haven't been, or there has been plenty again.
    told_at          timestamptz,
    PRIMARY KEY (org_id, address_space_id, network)
);
CREATE INDEX first_scan_allowances_age ON first_scan_allowances (at);
GRANT SELECT, INSERT, UPDATE, DELETE ON first_scan_allowances TO panoptes_app;

-- +goose Down
DROP TABLE first_scan_allowances;
DROP INDEX enrichment_jobs_latest;
DROP INDEX enrichment_jobs_out;
CREATE INDEX enrichment_jobs_waiting ON enrichment_jobs (org_id, address_space_id, start_before) WHERE finished_at IS NULL;
ALTER TABLE enrichment_jobs DROP COLUMN goes_first, DROP COLUMN by_age, DROP COLUMN lost_at;
DROP INDEX enrichment_schedule_first;
DROP INDEX enrichment_schedule_unsorted;
ALTER TABLE enrichment_schedule DROP COLUMN goes_first;
