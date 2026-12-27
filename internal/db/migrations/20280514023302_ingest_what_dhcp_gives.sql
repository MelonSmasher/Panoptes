-- +goose Up

-- What the devices in a network are given: which DNS servers and which gateways. All NULL: the server hasn't said. An empty list
-- means that it gives them none.
ALTER TABLE dhcp_scopes
    ADD COLUMN dns         inet[],
    ADD COLUMN gateways    inet[],
    -- Some devices there are given others.
    ADD COLUMN some_differ boolean,
    -- When it said so, by our clock. It doesn't with every list.
    ADD COLUMN given_at    timestamptz,
    ADD CONSTRAINT dhcp_scopes_given CHECK (num_nulls(dns, gateways, some_differ, given_at) IN (0, 4));

-- The same as eyes have heard it from DHCP servers, on the last day that each of them said something. Whoever isn't known to be
-- that server, or a router that passes its answers on, isn't believed. See internal/ingest/given.go.
CREATE TABLE dhcp_given (
    org_id    text NOT NULL,
    eye_id    text NOT NULL,
    interface text NOT NULL,
    server    text NOT NULL,
    network   cidr NOT NULL CHECK (family(network) = 4),
    what      text NOT NULL CHECK (what IN ('dns', 'gateway')),
    ip        inet NOT NULL CHECK (family(ip) = 4 AND masklen(ip) = 32),
    given_on  date NOT NULL,
    PRIMARY KEY (org_id, eye_id, interface, server, network, what, ip),
    FOREIGN KEY (org_id, eye_id, interface, server) REFERENCES dhcp_servers ON DELETE CASCADE
);
GRANT SELECT, INSERT, UPDATE, DELETE ON dhcp_given TO panoptes_app;

-- +goose Down
DROP TABLE dhcp_given;
ALTER TABLE dhcp_scopes DROP COLUMN dns, DROP COLUMN gateways, DROP COLUMN some_differ, DROP COLUMN given_at;
