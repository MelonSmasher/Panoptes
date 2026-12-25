-- +goose Up

-- The DNS servers that DHCP servers and routers name to the hosts of a network. If the router redirects all DNS to one
-- of them, that one really has a DNS server, though every other address seems to have it as well. Anybody on a network
-- can name one. All that does is that a port isn't questioned.
CREATE TABLE named_dns_servers (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL CHECK (masklen(ip) = CASE family(ip) WHEN 4 THEN 32 ELSE 128 END),
    -- When it was last named. It isn't written each time, so it can be an hour behind.
    named_at         timestamptz NOT NULL,
    PRIMARY KEY (org_id, address_space_id, ip),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces
);
GRANT SELECT, INSERT, UPDATE, DELETE ON named_dns_servers TO panoptes_app;

-- +goose Down
DROP TABLE named_dns_servers;
