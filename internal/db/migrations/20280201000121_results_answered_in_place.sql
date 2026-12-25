-- +goose Up

-- Ports where something else answers in place of the device that has the address, such as a router that redirects
-- all DNS to itself. A worker finds that out by asking addresses that nobody has. Such a port is never in
-- active_services. There's a row for as long as that's so at an address, as far as one worker can tell: from another
-- one's place in the network, it may be different.
CREATE TABLE stand_ins (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL CHECK (masklen(ip) = CASE family(ip) WHEN 4 THEN 32 ELSE 128 END),
    transport        text        NOT NULL CHECK (transport IN ('tcp', 'udp')),
    -- 0: every TCP port that takes connections and says nothing.
    port             integer     NOT NULL CHECK (port BETWEEN 0 AND 65535),
    worker_id        text        NOT NULL,
    -- What it answered: internal/enrich/contract.Likeness. Jobs carry it, for when a worker can't compare.
    answer           bytea       NOT NULL CHECK (octet_length(answer) = 32),
    protocol         text        NOT NULL DEFAULT '',
    first_at         timestamptz NOT NULL,
    -- When that was last proven, by asking addresses that nobody has. Remembering it isn't a proof.
    last_at          timestamptz NOT NULL,
    -- The job that found that it's over. The row stays until the next one. What that job finds on the port isn't news,
    -- because it may have been there all along.
    over_job         text,
    PRIMARY KEY (org_id, address_space_id, ip, transport, port, worker_id),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces,
    CHECK (last_at >= first_at)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON stand_ins TO panoptes_app;

-- In how many looks it turned out that it's really the device that answers, because the addresses that nobody has
-- don't. The last of them was at own_at, by own_worker.
ALTER TABLE active_services
    ADD COLUMN own_looks  integer NOT NULL DEFAULT 0,
    ADD COLUMN own_at     timestamptz,
    ADD COLUMN own_worker text;
-- So that a device which comes back has its ports as they were.
ALTER TABLE active_service_history ADD COLUMN own_looks integer NOT NULL DEFAULT 0;

-- stand_in: it never was the device's.
ALTER TABLE active_service_history DROP CONSTRAINT active_service_history_end_reason_check,
    ADD CONSTRAINT active_service_history_end_reason_check CHECK (end_reason IN ('closed', 'filtered', 'changed', 'moved', 'stand_in'));

-- What people have said about ports where that can't be told from outside: the device really has it.
CREATE TABLE own_ports (
    org_id    text        NOT NULL,
    device_id text        NOT NULL,
    transport text        NOT NULL CHECK (transport IN ('tcp', 'udp')),
    port      integer     NOT NULL CHECK (port BETWEEN 1 AND 65535),
    said_by   text        NOT NULL,
    said_at   timestamptz NOT NULL,
    PRIMARY KEY (org_id, device_id, transport, port),
    FOREIGN KEY (org_id, device_id) REFERENCES devices
);
GRANT SELECT, INSERT, DELETE ON own_ports TO panoptes_app;

-- That's something that people have decided about a device, so nothing hides or deletes it by itself. The rest is as it was.
CREATE OR REPLACE FUNCTION is_kept(p_org text, p_device text) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT EXISTS (SELECT 1 FROM devices d WHERE d.org_id = p_org AND d.device_id = p_device AND (d.known OR d.notes <> '' OR d.kind = 'infrastructure'))
        OR EXISTS (SELECT 1 FROM device_tags t WHERE t.org_id = p_org AND t.device_id = p_device)
        OR EXISTS (SELECT 1 FROM device_names n WHERE n.org_id = p_org AND n.device_id = p_device AND n.source = 'user')
        -- Merged with another one, or split off from it.
        OR EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = p_org AND m.device_id = p_device AND m.by_hand)
        -- One that's in the settings, whether or not anybody reads it. Before it has answered for the first time, that
        -- only shows by its address.
        OR EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = p_org AND i.device_id = p_device)
        OR EXISTS (SELECT 1 FROM bindings b JOIN infrastructure_devices i ON i.org_id = b.org_id AND i.address_space_id = b.address_space_id AND i.address = b.ip
            WHERE b.org_id = p_org AND b.device_id = p_device AND b.closed_at IS NULL AND i.device_id IS NULL)
        OR EXISTS (
            SELECT 1 FROM (SELECT p_device AS id UNION ALL SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = p_org AND a.new_device_id = p_device) x
            WHERE EXISTS (SELECT 1 FROM device_type_choices c WHERE c.org_id = p_org AND c.device_id = x.id)
                -- Scanned differently from others, or not at all.
                OR EXISTS (SELECT 1 FROM enrichment_settings e WHERE e.org_id = p_org AND e.device_id = x.id)
                -- Somebody has said that a port is really its own.
                OR EXISTS (SELECT 1 FROM own_ports o WHERE o.org_id = p_org AND o.device_id = x.id)
                OR EXISTS (SELECT 1 FROM vuln_suppressions v WHERE v.org_id = p_org AND v.device_id = x.id AND v.ended_at IS NULL))
$$;

-- +goose Down
CREATE OR REPLACE FUNCTION is_kept(p_org text, p_device text) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT EXISTS (SELECT 1 FROM devices d WHERE d.org_id = p_org AND d.device_id = p_device AND (d.known OR d.notes <> '' OR d.kind = 'infrastructure'))
        OR EXISTS (SELECT 1 FROM device_tags t WHERE t.org_id = p_org AND t.device_id = p_device)
        OR EXISTS (SELECT 1 FROM device_names n WHERE n.org_id = p_org AND n.device_id = p_device AND n.source = 'user')
        -- Merged with another one, or split off from it.
        OR EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = p_org AND m.device_id = p_device AND m.by_hand)
        -- One that's in the settings, whether or not anybody reads it. Before it has answered for the first time, that
        -- only shows by its address.
        OR EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = p_org AND i.device_id = p_device)
        OR EXISTS (SELECT 1 FROM bindings b JOIN infrastructure_devices i ON i.org_id = b.org_id AND i.address_space_id = b.address_space_id AND i.address = b.ip
            WHERE b.org_id = p_org AND b.device_id = p_device AND b.closed_at IS NULL AND i.device_id IS NULL)
        OR EXISTS (
            SELECT 1 FROM (SELECT p_device AS id UNION ALL SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = p_org AND a.new_device_id = p_device) x
            WHERE EXISTS (SELECT 1 FROM device_type_choices c WHERE c.org_id = p_org AND c.device_id = x.id)
                -- Scanned differently from others, or not at all.
                OR EXISTS (SELECT 1 FROM enrichment_settings e WHERE e.org_id = p_org AND e.device_id = x.id)
                OR EXISTS (SELECT 1 FROM vuln_suppressions v WHERE v.org_id = p_org AND v.device_id = x.id AND v.ended_at IS NULL))
$$;
DROP TABLE own_ports;
DELETE FROM active_service_history WHERE end_reason = 'stand_in';
ALTER TABLE active_service_history DROP CONSTRAINT active_service_history_end_reason_check,
    ADD CONSTRAINT active_service_history_end_reason_check CHECK (end_reason IN ('closed', 'filtered', 'changed', 'moved'));
ALTER TABLE active_services DROP COLUMN own_worker, DROP COLUMN own_at, DROP COLUMN own_looks;
ALTER TABLE active_service_history DROP COLUMN own_looks;
DROP TABLE stand_ins;
