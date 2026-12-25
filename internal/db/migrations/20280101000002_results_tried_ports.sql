-- Which ports have been tried on a device, at each of its addresses, so that one that's open at the
-- first try isn't taken for one that has just opened.

-- +goose Up
CREATE TABLE tried_ports (
    org_id           text           NOT NULL,
    address_space_id text           NOT NULL,
    ip               inet           NOT NULL,
    -- Who had the address. Whoever has it next starts from nothing, and a device that comes back doesn't.
    device_id        text           NOT NULL,
    -- The ports that were tried while the host answered something. One that stays silent while nothing
    -- else answers either may as well not have been tried.
    tcp              int4multirange NOT NULL DEFAULT '{}',
    udp              int4multirange NOT NULL DEFAULT '{}',
    tried_at         timestamptz    NOT NULL, -- the last time that the address was looked at
    PRIMARY KEY (org_id, address_space_id, ip, device_id),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces ON DELETE CASCADE,
    FOREIGN KEY (org_id, device_id) REFERENCES devices ON DELETE CASCADE
);
CREATE INDEX tried_ports_device ON tried_ports (org_id, device_id);
CREATE INDEX tried_ports_age ON tried_ports (tried_at);
GRANT SELECT, INSERT, UPDATE, DELETE ON tried_ports TO panoptes_app;

-- +goose Down
DROP TABLE tried_ports;
