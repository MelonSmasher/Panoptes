-- +goose Up
SET LOCAL lock_timeout = '3s';

-- A temporary restriction belongs to a device that might be at this address. Removing it must never erase a person's choice.
-- Changes to scan settings replace the row. A picture decision instead replaces its revision.
ALTER TABLE enrichment_settings ADD COLUMN waiting_off boolean NOT NULL DEFAULT false;
-- Keep the previous decision on this exact picture choice, only until
-- the matching temporary revision is released. Never transfer it by IP or MAC.
ALTER TABLE picture_choices
    ADD COLUMN waiting_revision uuid,
    ADD COLUMN waiting_prior_by text,
    ADD COLUMN waiting_prior_at timestamptz;

-- What people have decided about a single device that the database doesn't know after a restore, because it was found after the backup. It waits here
-- until ingest finds the device again. Then the device has it before anybody asks for a scan. See the packages chosen and keepaway.
CREATE TABLE waiting_choices (
    org_id         text        NOT NULL REFERENCES organizations,
    -- What the device was called before the restore. If the database knows it all the same, only some of its MAC addresses are missing.
    device_id      text        NOT NULL,
    -- These are as in enrichment_settings.
    off            boolean     NOT NULL,
    every          interval    CHECK (every >= interval '1 hour'),
    profile        text        NOT NULL CHECK (profile IN ('default', 'full')),
    -- And these as in picture_choices: whether it's allowed, who has said so, and when. NULL: nobody has said anything.
    vnc            jsonb,
    camera         jsonb,
    -- Those of its MAC addresses that no device has yet.
    macs           macaddr[]   NOT NULL,
    -- Where it was last, each with the address space and the address. Many devices are first seen by their address only.
    places         jsonb       NOT NULL,
    -- The devices without a MAC address that were seen there since. Nobody knows whether one of them is this one. Until then, each has its no.
    lent           text[]      NOT NULL DEFAULT '{}',
    -- Unbound devices which have already received this restriction. A first
    -- binding cannot undo a subsequent explicit decision about that same ID.
    applied        text[]      NOT NULL DEFAULT '{}',
    PRIMARY KEY (org_id, device_id),
    CHECK (cardinality(macs) > 0 OR jsonb_array_length(places) > 0)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON waiting_choices TO panoptes_app;
-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
            ('waiting_choices', 'goes', 0, $q$(t.device_id IN (SELECT device_id FROM parts) OR t.macs && ARRAY(SELECT mac FROM alone))$q$, $q$$q$),
            ('waiting_choices', 'changes', 0, $q$(t.lent || t.applied) && ARRAY(SELECT device_id FROM parts) AND NOT (t.device_id IN (SELECT device_id FROM parts) OR t.macs && ARRAY(SELECT mac FROM alone))$q$, $q$lent = ARRAY(SELECT d FROM unnest(t.lent) WITH ORDINALITY u (d, n) WHERE d NOT IN (SELECT device_id FROM parts) ORDER BY n), applied = ARRAY(SELECT d FROM unnest(t.applied) WITH ORDINALITY u (d, n) WHERE d NOT IN (SELECT device_id FROM parts) ORDER BY n)$q$) ON CONFLICT DO NOTHING;
    END IF;
END $do$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL lock_timeout = '3s';
DELETE FROM device_stores WHERE table_name = 'waiting_choices';
DROP TABLE waiting_choices;
ALTER TABLE enrichment_settings DROP COLUMN waiting_off;
ALTER TABLE picture_choices
    DROP COLUMN waiting_revision,
    DROP COLUMN waiting_prior_by,
    DROP COLUMN waiting_prior_at;
