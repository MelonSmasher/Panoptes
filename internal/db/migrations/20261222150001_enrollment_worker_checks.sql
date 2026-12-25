-- +goose Up

-- When a worker last asked what it must leave alone, which it does several times a minute, and
-- what it said about itself. One that can't ask doesn't connect to anything.
ALTER TABLE workers
    ADD COLUMN checked_at      timestamptz,
    ADD COLUMN program_version text    NOT NULL DEFAULT '',
    ADD COLUMN jobs            integer NOT NULL DEFAULT 0;
GRANT UPDATE (checked_at, program_version, jobs) ON workers TO panoptes_app;

-- +goose Down
ALTER TABLE workers DROP COLUMN jobs, DROP COLUMN program_version, DROP COLUMN checked_at;
