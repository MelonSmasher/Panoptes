-- One device can name any number of DHCP servers. Each only gets a share of the room for new ones, and what
-- there was no room for is counted.

-- +goose Up
-- Who named it first: the sender of the packet, which can be the server itself, a relay or a client. NULL if
-- that isn't known, as for those from before this.
ALTER TABLE dhcp_servers ADD COLUMN named_by macaddr;
ALTER TABLE dhcp_segments
    ADD COLUMN refused         bigint      NOT NULL DEFAULT 0,
    ADD COLUMN last_refused_at timestamptz;

-- +goose Down
ALTER TABLE dhcp_segments DROP COLUMN last_refused_at, DROP COLUMN refused;
ALTER TABLE dhcp_servers DROP COLUMN named_by;
