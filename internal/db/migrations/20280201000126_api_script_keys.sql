-- Keys for scripts, which search and export. They're with the lookup keys, so that whoever shuts somebody out gets to
-- see both. A key of the one kind is none of the other: a script key has no address spaces, because it's for all of them,
-- and a lookup takes one that has.

-- +goose Up

ALTER TABLE lookup_keys
    ADD COLUMN kind           text NOT NULL DEFAULT 'lookup' CHECK (kind IN ('lookup', 'script')),
    ADD COLUMN last_used_from text NOT NULL DEFAULT '',
    ADD COLUMN expires_at     timestamptz, -- NULL: never
    ADD COLUMN woken_at       timestamptz; -- when somebody last let it be used again
ALTER TABLE lookup_keys DROP CONSTRAINT lookup_keys_groups_check,
    ADD CONSTRAINT lookup_keys_groups_check CHECK (groups <@ CASE kind WHEN 'script' THEN ARRAY['vulns', 'notes'] ELSE ARRAY['services', 'vulns'] END);
GRANT UPDATE (last_used_from, woken_at) ON lookup_keys TO panoptes_app;

-- What scripts have asked for. One row for each request that got an answer, or a part of one. The rows never change.
CREATE TABLE script_log (
    org_id   text        NOT NULL,
    asked_id text        NOT NULL,
    key_id   text        NOT NULL,
    asked_at timestamptz NOT NULL,
    client   text        NOT NULL, -- the address it came from
    call     text        NOT NULL CHECK (call IN ('search', 'count', 'device', 'export')),
    query    text        NOT NULL, -- written out in full, or the device's ID
    found    bigint      NOT NULL, -- how many devices match
    PRIMARY KEY (org_id, asked_id, asked_at)
) PARTITION BY RANGE (asked_at);
CREATE INDEX script_log_key ON script_log (org_id, key_id, asked_at);
CREATE TABLE script_log_default PARTITION OF script_log DEFAULT;
GRANT SELECT, INSERT ON script_log TO panoptes_app;

-- +goose Down
DROP TABLE script_log;
DELETE FROM lookup_keys WHERE kind = 'script';
ALTER TABLE lookup_keys DROP CONSTRAINT lookup_keys_groups_check;
ALTER TABLE lookup_keys DROP COLUMN kind, DROP COLUMN last_used_from, DROP COLUMN expires_at, DROP COLUMN woken_at,
    ADD CONSTRAINT lookup_keys_groups_check CHECK (groups <@ ARRAY['services', 'vulns']);
