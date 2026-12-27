-- +goose Up
-- The addresses that only the names of a device's interfaces say, where its own list leaves them out. None of them is also in
-- infrastructure_addresses. Nobody has seen the device answer there, so they're in a table of their own: whoever asks which addresses
-- a device has doesn't get them without asking for them, too.
CREATE TABLE infrastructure_named_addresses (
    org_id                   text    NOT NULL,
    infrastructure_device_id text    NOT NULL,
    address_space_id         text    NOT NULL,
    ip                       inet    NOT NULL CHECK (family(ip) = 4 AND masklen(ip) = 32),
    if_index                 bigint  NOT NULL,
    prefix_length            integer NOT NULL CHECK (prefix_length BETWEEN 1 AND 32),
    PRIMARY KEY (org_id, infrastructure_device_id, address_space_id, ip),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE,
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces
);
CREATE INDEX infrastructure_named_addresses_ip ON infrastructure_named_addresses (org_id, address_space_id, ip);
GRANT SELECT, INSERT, UPDATE, DELETE ON infrastructure_named_addresses TO panoptes_app;

-- +goose Down
DROP TABLE infrastructure_named_addresses;
