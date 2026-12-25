-- +goose Up

-- The lists of a run are only good for the absence rules, for a while. After that they're dropped,
-- and the rules leave the run out: without its lists, it says something else.
ALTER TABLE collection_runs ADD COLUMN lists_dropped boolean NOT NULL DEFAULT false;
CREATE INDEX collection_runs_lists ON collection_runs (org_id, received_at)
    WHERE NOT lists_dropped AND (silent <> '[]' OR skipped <> '{}' OR jsonb_array_length(errors) > 1);
GRANT UPDATE (silent, skipped, errors, lists_dropped) ON collection_runs TO panoptes_app;

-- +goose Down
REVOKE UPDATE (silent, skipped, errors, lists_dropped) ON collection_runs FROM panoptes_app;
DROP INDEX collection_runs_lists;
ALTER TABLE collection_runs DROP COLUMN lists_dropped;
