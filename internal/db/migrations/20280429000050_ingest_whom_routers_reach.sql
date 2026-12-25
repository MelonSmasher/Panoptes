-- +goose Up

-- reached: a host that only routers know is gone if none of them has reached it for long, by its own word. It counts from now
-- on, because it wasn't kept for that long before.
INSERT INTO rules_since (rule) VALUES ('reached');

-- Since when a router has told, for the IPv4 entries of a cache, how sure it is of each, up to its newest reading and without a
-- break. If it can't be read for a while, or leaves that out, it starts over.
CREATE TABLE router_states (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    context                  text        NOT NULL DEFAULT '',
    told_from                timestamptz,          -- NULL: its newest reading left that out
    told_until               timestamptz NOT NULL, -- the newest reading, whether or not it told
    -- How many seconds it was between the last few readings, the newest at the end, without the times in which it couldn't be read.
    pauses                   integer[]   NOT NULL DEFAULT '{}',
    -- When it had just reached anybody at all.
    reached_at               timestamptz,
    -- Whether it has ever said anything else than "reachable". Until then, that means nothing: some say it of every entry.
    shown                    boolean     NOT NULL DEFAULT false,
    -- Whether it has ever called an entry reachable.
    reaches                  boolean     NOT NULL DEFAULT false,
    PRIMARY KEY (org_id, infrastructure_device_id, context),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE,
    CHECK (told_from <= told_until)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON router_states TO panoptes_app;

-- The first poll at which the router had just reached the host after nobody was found at the address.
ALTER TABLE router_listings ADD COLUMN back_at timestamptz;
-- Since when each reading has said how sure the router is of this entry, while its address has been in a range. NULL: the newest
-- one left that out, or it's IPv6. Some routers only say it of a part of their entries.
ALTER TABLE router_listings ADD COLUMN stated_from timestamptz;

-- +goose Down
ALTER TABLE router_listings DROP COLUMN stated_from;
ALTER TABLE router_listings DROP COLUMN back_at;
DROP TABLE router_states;
DELETE FROM rules_since WHERE rule = 'reached';
