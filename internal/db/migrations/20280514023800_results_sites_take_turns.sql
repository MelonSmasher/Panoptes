-- +goose Up

-- What decides whose turn it is among the sites (see package results, turns.go): since when the device of a job had been waiting, at which site
-- it was, going by its page, and in which network. NULL: the version before has issued
-- the job. Then it's the device's site by now, and the time when the job was issued. With a million jobs, all of this takes 0.3 seconds.
ALTER TABLE enrichment_jobs ADD COLUMN waited_since timestamptz, ADD COLUMN turn_site text, ADD COLUMN network cidr;
-- Where nobody gets in, and how the last jobs of a network ended.
CREATE INDEX enrichment_jobs_refused ON enrichment_jobs (org_id, finished_at) WHERE outcome = 'refused';
CREATE INDEX enrichment_jobs_network ON enrichment_jobs (org_id, address_space_id, network, finished_at DESC) WHERE network IS NOT NULL;

-- +goose Down
DROP INDEX enrichment_jobs_network;
DROP INDEX enrichment_jobs_refused;
ALTER TABLE enrichment_jobs DROP COLUMN network, DROP COLUMN turn_site, DROP COLUMN waited_since;
