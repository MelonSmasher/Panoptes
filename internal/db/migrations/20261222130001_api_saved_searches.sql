-- +goose Up

-- Searches that somebody wants to run again.
CREATE TABLE saved_searches (
    org_id      text        NOT NULL REFERENCES organizations,
    search_id   text        NOT NULL CHECK (search_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    -- NULL: it came with the installation.
    owner_id    text,
    name        text        NOT NULL CHECK (name <> ''),
    description text        NOT NULL DEFAULT '',
    -- As it was typed, and written out in full with the defaults of that day. The second one is
    -- what's run, so that it goes on meaning the same.
    query       text        NOT NULL,
    normalized  text        NOT NULL,
    -- Everybody can see it, and not only its owner.
    shared      boolean     NOT NULL,
    -- It's on the home page of whoever can see it.
    tile        boolean     NOT NULL DEFAULT false,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, search_id),
    FOREIGN KEY (org_id, owner_id) REFERENCES users (org_id, user_id),
    CHECK (shared OR owner_id IS NOT NULL)
);
CREATE UNIQUE INDEX saved_searches_shared_name ON saved_searches (org_id, lower(name)) WHERE shared;
CREATE UNIQUE INDEX saved_searches_own_name ON saved_searches (org_id, owner_id, lower(name)) WHERE NOT shared;
GRANT SELECT, INSERT, DELETE, UPDATE (name, description, query, normalized, shared, tile, updated_at) ON saved_searches TO panoptes_app;

-- When the first ones were added. They aren't added again, because somebody may have deleted them.
ALTER TABLE organizations ADD COLUMN searches_added_at timestamptz;
GRANT UPDATE (searches_added_at) ON organizations TO panoptes_app;

-- +goose Down
ALTER TABLE organizations DROP COLUMN searches_added_at;
DROP TABLE saved_searches;
