-- Where routers send what isn't for their own networks. The network on the way there is the provider's side, which
-- nobody should be offered to scan.

-- +goose Up
CREATE TABLE infrastructure_default_routes (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    address_space_id         text        NOT NULL,
    -- 0 if it doesn't say, and 0.0.0.0 if there's no next router, or if it doesn't say.
    if_index                 bigint      NOT NULL,
    next_hop                 inet        NOT NULL,
    -- When it was last seen, to the day. One that's gone is kept for a while: the line to a second provider is only
    -- there when the first one is down. No row at all means that nobody knows.
    last_seen                timestamptz NOT NULL,
    PRIMARY KEY (org_id, infrastructure_device_id, address_space_id, if_index, next_hop),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE,
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces ON DELETE CASCADE
);
GRANT SELECT, INSERT, UPDATE, DELETE ON infrastructure_default_routes TO panoptes_app;

-- +goose Down
DROP TABLE infrastructure_default_routes;
