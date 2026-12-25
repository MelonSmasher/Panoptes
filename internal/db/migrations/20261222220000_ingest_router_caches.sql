-- +goose Up

-- What the ARP and neighbor caches of polled routers said, and when. The rules in
-- internal/identity work out from it who has an address on a network that no eye is on. A cache
-- goes by its router and context, as in infrastructure_snapshots.

-- When each cache was read in full.
CREATE TABLE router_polls (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    context                  text        NOT NULL DEFAULT '',
    polled_at                timestamptz NOT NULL,
    PRIMARY KEY (org_id, infrastructure_device_id, context, polled_at),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
);

-- From when to when a cache had the same MAC for an address, without a poll in between that
-- didn't. A row isn't written again while that goes on.
CREATE TABLE router_listings (
    org_id                   text        NOT NULL,
    listing_id               text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    context                  text        NOT NULL DEFAULT '',
    address_space_id         text        NOT NULL,
    ip                       inet        NOT NULL CHECK (masklen(ip) = CASE family(ip) WHEN 4 THEN 32 ELSE 128 END),
    mac                      macaddr     NOT NULL,
    site_id                  text        NOT NULL DEFAULT '',
    -- The newest poll before it, which didn't have the pair. NULL: there was none, so nobody
    -- knows how long the router had had it.
    floor_at                 timestamptz,
    first_at                 timestamptz NOT NULL,
    -- The last poll that had it, and the first one after that. Both are NULL while the newest
    -- poll of the cache still has it.
    last_at                  timestamptz,
    end_at                   timestamptz,
    poll_interval            interval    NOT NULL,
    PRIMARY KEY (org_id, listing_id),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE,
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces,
    CHECK ((last_at IS NULL) = (end_at IS NULL)),
    CHECK (floor_at < first_at AND first_at <= last_at AND last_at < end_at)
);
CREATE INDEX router_listings_address ON router_listings (org_id, address_space_id, ip);
CREATE INDEX router_listings_cache ON router_listings (org_id, infrastructure_device_id, context, end_at);

-- The addresses that keep changing hands, by what routers say. There's a row for as long as
-- that's so. Two hosts may both be using the address, so nobody should look at one of them by
-- it: no job is made for it, and none can be asked for.
CREATE TABLE unsettled_addresses (
    org_id              text        NOT NULL,
    address_space_id    text        NOT NULL,
    ip                  inet        NOT NULL CHECK (masklen(ip) = CASE family(ip) WHEN 4 THEN 32 ELSE 128 END),
    since               timestamptz NOT NULL,
    -- The device whose hold on it was announced last, for the rules. NULL: none.
    announced_device_id text,
    PRIMARY KEY (org_id, address_space_id, ip),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces,
    FOREIGN KEY (org_id, announced_device_id) REFERENCES devices
);

GRANT SELECT, INSERT, DELETE ON router_polls TO panoptes_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON router_listings, unsettled_addresses TO panoptes_app;

-- +goose Down
DROP TABLE unsettled_addresses;
DROP TABLE router_listings;
DROP TABLE router_polls;
