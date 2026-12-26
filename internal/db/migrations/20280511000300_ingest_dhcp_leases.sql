-- +goose Up

-- DHCP servers that send their leases themselves (see docs/dhcp-leases.md). Those that eyes have heard are in dhcp_servers.
CREATE TABLE lease_servers (
    org_id           text        NOT NULL REFERENCES organizations,
    server_id        text        NOT NULL,
    name             text        NOT NULL CHECK (name <> ''),
    -- Where all of its addresses are.
    address_space_id text        NOT NULL,
    -- NULL: revoked.
    key_hash         text        UNIQUE,
    created_at       timestamptz NOT NULL DEFAULT now(),
    -- When its last whole list was here, by our clock, and what time it was there then. Older lists are refused.
    heard_at         timestamptz,
    sent_at          timestamptz,
    -- When ingest last gave devices names by it. NULL or before heard_at: it has to.
    named_at         timestamptz,
    -- The next time a lease loses its say, even if no list comes.
    reconsider_at    timestamptz,
    -- What was in that list: all leases, those of known devices, those that couldn't be used, by reason, and the networks
    -- that the server couldn't read.
    leases           integer     NOT NULL DEFAULT 0,
    known            integer     NOT NULL DEFAULT 0,
    refused          jsonb       NOT NULL DEFAULT '{}',
    unread           text[]      NOT NULL DEFAULT '{}',
    -- How many leases and networks it has sent since then, also in lists that never got complete.
    hour_began       timestamptz,
    hour_taken       integer     NOT NULL DEFAULT 0,
    -- Somebody has removed it. Ingest takes the names away that only it gave, and then the row goes.
    removed_at       timestamptz,
    PRIMARY KEY (org_id, server_id),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces
);
CREATE UNIQUE INDEX lease_servers_name ON lease_servers (org_id, name) WHERE removed_at IS NULL;

-- A list that's still arriving, part by part. Leases of unknown devices are only counted.
CREATE TABLE lease_parts (
    org_id      text        NOT NULL,
    server_id   text        NOT NULL,
    snapshot_id text        NOT NULL,
    part        integer     NOT NULL,
    parts       integer     NOT NULL,
    sent_at     timestamptz NOT NULL,
    received_at timestamptz NOT NULL,
    leases      integer     NOT NULL,
    refused     jsonb       NOT NULL,
    unread      text[]      NOT NULL,
    known       jsonb       NOT NULL,
    PRIMARY KEY (org_id, server_id, snapshot_id, part),
    FOREIGN KEY (org_id, server_id) REFERENCES lease_servers ON DELETE CASCADE
);

-- The leases of known devices, as each server has them now. That's no sign that a device is there.
CREATE TABLE dhcp_leases (
    org_id     text        NOT NULL,
    server_id  text        NOT NULL,
    ip         inet        NOT NULL,
    mac        macaddr     NOT NULL,
    name       text        NOT NULL DEFAULT '',
    state      text        NOT NULL CHECK (state IN ('active', 'reserved_active', 'reserved_inactive')),
    -- When it ends, as the server says. NULL: never, or it doesn't say.
    until_at   timestamptz,
    -- The server didn't say this yet in the list from then. NULL: it was in its first one.
    changed_at timestamptz,
    -- When this lease was last read. Lists that missed its network don't count.
    confirmed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, server_id, ip),
    FOREIGN KEY (org_id, server_id) REFERENCES lease_servers ON DELETE CASCADE
);
CREATE INDEX dhcp_leases_mac ON dhcp_leases (org_id, mac);

-- Every name that a server has ever given one of those MAC addresses, to know which ones are only its own.
CREATE TABLE lease_names (
    org_id    text    NOT NULL,
    server_id text    NOT NULL,
    mac       macaddr NOT NULL,
    name      text    NOT NULL,
    PRIMARY KEY (org_id, server_id, mac, name),
    FOREIGN KEY (org_id, server_id) REFERENCES lease_servers ON DELETE CASCADE
);
CREATE INDEX lease_names_mac ON lease_names (org_id, mac);

GRANT SELECT, INSERT, UPDATE, DELETE ON lease_servers, lease_parts, dhcp_leases, lease_names TO panoptes_app;

-- A name that a DHCP server has for a device, because the device has said it there.
ALTER TABLE device_names DROP CONSTRAINT device_names_source_check;
ALTER TABLE device_names ADD CONSTRAINT device_names_source_check CHECK (source IN ('user', 'dhcp', 'lease', 'mdns', 'netbios', 'rdns'));

-- To find what a server that's removed has said.
CREATE INDEX device_names_lease ON device_names (org_id, mac) WHERE source = 'lease';

-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
            ('dhcp_leases', 'goes', 0, $q$t.mac IN (SELECT mac FROM macs)$q$, $q$$q$),
            ('lease_names', 'goes', 0, $q$t.mac IN (SELECT mac FROM macs)$q$, $q$$q$),
            ('lease_parts', 'goes', 0, $q$EXISTS (SELECT 1 FROM macs x WHERE position(x.mac::text IN t.known::text) > 0)$q$, $q$$q$) ON CONFLICT DO NOTHING;
    END IF;
END $do$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        DELETE FROM device_stores WHERE table_name IN ('dhcp_leases', 'lease_names', 'lease_parts');
    END IF;
END $do$;
-- +goose StatementEnd
DROP INDEX device_names_lease;
-- With a new version, the search looks at these devices again.
WITH gone AS (DELETE FROM device_names WHERE source = 'lease' RETURNING org_id, device_id)
UPDATE devices d SET version = version + 1 WHERE (d.org_id, d.device_id) IN (SELECT org_id, device_id FROM gone);
ALTER TABLE device_names DROP CONSTRAINT device_names_source_check;
ALTER TABLE device_names ADD CONSTRAINT device_names_source_check CHECK (source IN ('user', 'dhcp', 'mdns', 'netbios', 'rdns'));
DROP TABLE lease_names, dhcp_leases, lease_parts, lease_servers;
