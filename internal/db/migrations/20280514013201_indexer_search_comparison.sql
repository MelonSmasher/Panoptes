-- +goose Up

-- What came of comparing the search index with the database, which happens about once a day. There's one row at most, and it's about
-- the whole installation, and not about an organization.
CREATE TABLE search_comparison (
    singleton     boolean     PRIMARY KEY DEFAULT true CHECK (singleton),
    since         timestamptz NOT NULL DEFAULT now(),
    -- When to compare it next, if that's sooner than at night: somebody has asked for it, or it has to be seen whether what differed
    -- is right by then.
    requested_at  timestamptz,
    -- The rest up to rebuilt_at is about the last comparison. NULL: there hasn't been one.
    finished_at   timestamptz,
    -- How many devices there were, how many the index lacked, had as they once were, or had without there being one, and how many it
    -- had at a later version than the database.
    devices       bigint      NOT NULL DEFAULT 0,
    missing       bigint      NOT NULL DEFAULT 0,
    old           bigint      NOT NULL DEFAULT 0,
    extra         bigint      NOT NULL DEFAULT 0,
    ahead         bigint      NOT NULL DEFAULT 0,
    -- How many had been put right a day before.
    again         bigint      NOT NULL DEFAULT 0,
    -- How many comparisons in a row have found something.
    rounds        integer     NOT NULL DEFAULT 0,
    -- When the index was built again because the database was older than it.
    rebuilt_at    timestamptz,
    -- When the queue of what's to be indexed was made. If that's another one, NATS has lost what was in it.
    queue_made_at timestamptz,
    -- Since when searches haven't worked at all. NULL: they do.
    away_since    timestamptz,
    -- What people have been told of last: that searches don't work, or that the index differed. '': all is well. Once searches work
    -- again, it's 'differs' until a comparison finds nothing.
    told          text        NOT NULL DEFAULT '' CHECK (told IN ('', 'away', 'differs'))
);

-- Which devices differed the last time, and since when they've done so each time.
CREATE TABLE search_differences (
    org_id    text        NOT NULL,
    device_id text        NOT NULL,
    since     timestamptz NOT NULL,
    PRIMARY KEY (org_id, device_id),
    FOREIGN KEY (org_id, device_id) REFERENCES devices
);

GRANT SELECT, INSERT, UPDATE, DELETE ON search_comparison, search_differences TO panoptes_app;

-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
            ('search_differences', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$) ON CONFLICT DO NOTHING;
    END IF;
END $do$;
-- +goose StatementEnd

-- +goose Down
DELETE FROM device_stores WHERE table_name = 'search_differences';
DROP TABLE search_differences;
DROP TABLE search_comparison;
