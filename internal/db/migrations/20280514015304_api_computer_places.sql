-- +goose Up

-- Where the computers of a directory are in the network, by their names in DNS. See internal/api/computer_places.go.
ALTER TABLE directory_computers
    -- What this server's DNS last said about dns_host_name, and when it was asked.
    ADD COLUMN dns_ips      inet[]      NOT NULL DEFAULT '{}',
    ADD COLUMN dns_asked_at timestamptz;
-- When the last look for its computers began.
ALTER TABLE directory_computer_sources ADD COLUMN placed_at timestamptz;

-- The MAC addresses with which a computer was found: DNS had its name for them, and the device said the same name itself. It's probably
-- the computer, and nothing more certain than that. It stays while the computer is off.
CREATE TABLE directory_computer_places (
    org_id    text        NOT NULL REFERENCES organizations,
    -- directory_computers.object_id. Several sources can have the same computer.
    object_id text        NOT NULL,
    mac       macaddr     NOT NULL,
    first_at  timestamptz NOT NULL,
    last_at   timestamptz NOT NULL,
    -- Since when something speaks against it. The row stays for a while, because it shows that several computers use one adapter.
    ended_at  timestamptz,
    PRIMARY KEY (org_id, object_id, mac)
);
CREATE INDEX directory_computer_places_mac ON directory_computer_places (org_id, mac);
GRANT SELECT, INSERT, UPDATE, DELETE ON directory_computer_places TO panoptes_app;

INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
    ('directory_computer_places', 'goes', 0, 't.mac IN (SELECT mac FROM macs)', '');

-- +goose Down
DELETE FROM device_stores WHERE table_name = 'directory_computer_places';
DROP TABLE directory_computer_places;
ALTER TABLE directory_computer_sources DROP COLUMN placed_at;
ALTER TABLE directory_computers DROP COLUMN dns_asked_at, DROP COLUMN dns_ips;
