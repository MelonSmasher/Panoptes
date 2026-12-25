-- +goose Up

-- Where eyes have seen the MAC addresses that polled devices list as their interfaces': only what a packet
-- with both has shown, and never what a switch says. Whose they are goes by this.
CREATE TABLE interface_sightings (
    org_id           text        NOT NULL,
    mac              macaddr     NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL,
    first_at         timestamptz NOT NULL,
    -- To the hour.
    last_at          timestamptz NOT NULL,
    PRIMARY KEY (org_id, mac, address_space_id, ip),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces
);
CREATE INDEX interface_sightings_address ON interface_sightings (org_id, address_space_id, ip);

-- What a polled device has stopped listing: addresses at which one of those has been seen, and MAC addresses
-- that it still has in the inventory.
CREATE TABLE infrastructure_former_addresses (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    address_space_id         text        NOT NULL,
    ip                       inet        NOT NULL,
    gone_at                  timestamptz NOT NULL,
    PRIMARY KEY (org_id, infrastructure_device_id, address_space_id, ip),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
);
CREATE TABLE infrastructure_former_macs (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    mac                      macaddr     NOT NULL,
    gone_at                  timestamptz NOT NULL,
    PRIMARY KEY (org_id, infrastructure_device_id, mac),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
);
CREATE INDEX infrastructure_former_macs_mac ON infrastructure_former_macs (org_id, mac);

-- When the last reading but one of its interfaces began, and of its addresses.
ALTER TABLE infrastructure_state ADD COLUMN interfaces_before timestamptz, ADD COLUMN addresses_before timestamptz;

-- The address at which an eye has seen the MAC address, if the device lists that too, and nobody can tell whose
-- the MAC address is. A person may know.
ALTER TABLE infrastructure_claims ADD COLUMN listed_space_id text, ADD COLUMN listed_ip inet;

GRANT SELECT, INSERT, UPDATE, DELETE ON interface_sightings, infrastructure_former_addresses, infrastructure_former_macs TO panoptes_app;

-- What's known of the devices that are there already.
INSERT INTO interface_sightings (org_id, mac, address_space_id, ip, first_at, last_at)
    SELECT b.org_id, b.mac, b.address_space_id, b.ip, min((s ->> 'first')::timestamptz), max((s ->> 'last')::timestamptz)
    FROM (SELECT org_id, device_id, mac, address_space_id, ip, sources FROM bindings
        UNION ALL SELECT org_id, device_id, mac, address_space_id, ip, sources FROM binding_history WHERE closed_at > now() - interval '30 days') b
    CROSS JOIN jsonb_array_elements(b.sources) s
    WHERE b.device_id IS NOT NULL AND EXISTS (SELECT 1 FROM infrastructure_interfaces i WHERE i.org_id = b.org_id AND i.mac = b.mac)
        AND s ->> 'method' IN ('arp_sweep', 'arp_refresh', 'ipv6_probe', 'neighbor_table', 'arp', 'nd', 'dhcp', 'dhcpv6')
        AND (s ->> 'last')::timestamptz > now() - interval '30 days'
    GROUP BY 1, 2, 3, 4;
-- Who answered first where a device is polled. The others there can't have been earlier.
INSERT INTO interface_sightings AS o (org_id, mac, address_space_id, ip, first_at, last_at)
    SELECT t.org_id, t.answered_mac, d.address_space_id, d.address,
        coalesce((SELECT min(s.first_at) FROM interface_sightings s WHERE s.org_id = t.org_id AND s.address_space_id = d.address_space_id AND s.ip = d.address), t.answered_at) - interval '1 second', t.answered_at
    FROM infrastructure_state t JOIN infrastructure_devices d USING (org_id, infrastructure_device_id) WHERE t.answered_mac IS NOT NULL
    ON CONFLICT (org_id, mac, address_space_id, ip) DO UPDATE SET first_at = EXCLUDED.first_at, last_at = greatest(o.last_at, EXCLUDED.last_at);
-- infrastructure_state.answered_mac isn't used any more. The version before still needs it.

-- +goose Down
ALTER TABLE infrastructure_claims DROP COLUMN listed_ip, DROP COLUMN listed_space_id;
ALTER TABLE infrastructure_state DROP COLUMN addresses_before, DROP COLUMN interfaces_before;
DROP TABLE infrastructure_former_macs;
DROP TABLE infrastructure_former_addresses;
DROP TABLE interface_sightings;
