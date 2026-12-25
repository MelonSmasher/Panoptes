-- A scan in which the worker was let near none of the device's addresses isn't a scan. This is what it was
-- kept from, and whether anything answered at all.

-- +goose Up
-- What has arrived of a run so far: whether an address was looked at, whether one answered, and the ones that
-- the worker left alone, as [{"ip": "192.0.2.7", "why": "forbidden"}].
ALTER TABLE enrichment_runs
    ADD COLUMN looked   boolean NOT NULL DEFAULT false,
    ADD COLUMN answered boolean NOT NULL DEFAULT false,
    ADD COLUMN refusals jsonb   NOT NULL DEFAULT '[]';
-- The same of the last job. refused_looks is how many in a row have looked at nothing.
ALTER TABLE enrichment_schedule
    ADD COLUMN silent        boolean NOT NULL DEFAULT false,
    ADD COLUMN refusals      jsonb   NOT NULL DEFAULT '[]',
    ADD COLUMN refused_looks integer NOT NULL DEFAULT 0 CHECK (refused_looks >= 0);

-- +goose Down
ALTER TABLE enrichment_schedule DROP COLUMN refused_looks, DROP COLUMN refusals, DROP COLUMN silent;
ALTER TABLE enrichment_runs DROP COLUMN refusals, DROP COLUMN answered, DROP COLUMN looked;
