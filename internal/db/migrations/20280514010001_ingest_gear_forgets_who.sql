-- +goose Up
-- Switches, routers and access points that somebody has deleted, in the settings or in the inventory. No login of a management network goes to
-- that hardware any more until somebody has it read: in no network, also none that's added later, in no address space, and at none of its addresses.
-- A row has no end by age, because the hardware can still be in a cupboard. It goes when somebody ticks it in the list, hands it over to its network
-- after having added it by hand. Removing a network isn't such a choice.
CREATE TABLE deleted_gear (
    org_id          text        NOT NULL REFERENCES organizations,
    deleted_gear_id text        NOT NULL,
    -- All of its burned-in MAC addresses that anything knew, without those that software makes up or that move from one device to another.
    macs            macaddr[]   NOT NULL,
    -- Its SNMPv3 engines. Before a login, a copied configuration alone doesn't outweigh a new management MAC.
    engine_ids      bytea[]     NOT NULL,
    -- The chassis serial numbers of its hardware: a stack with another master still shares one.
    serial_numbers  text[]      NOT NULL DEFAULT '{}',
    -- Where it was last, if no burned-in MAC address of it is known: the address space, a blank, and the address
    -- (plus a blank and its made-up MAC address, if it had one).
    addresses       text[]      NOT NULL,
    -- What it was in the settings (infrastructure_device_id). Those IDs are never given again, so one that's there all the same was
    -- brought back by a restore.
    records         text[]      NOT NULL DEFAULT '{}',
    deleted_at      timestamptz NOT NULL,
    -- Empty: a restore had brought it back.
    deleted_by      text        NOT NULL,
    PRIMARY KEY (org_id, deleted_gear_id),
    CHECK (cardinality(macs) = 0 OR cardinality(addresses) = 0),
    CHECK (cardinality(macs) + cardinality(engine_ids) + cardinality(serial_numbers) + cardinality(addresses) + cardinality(records) > 0)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON deleted_gear TO panoptes_app;

-- Deletions that are over, so that an older backup doesn't bring them back: somebody has chosen the gear again, its row went into that of another
-- deletion, or all of it is in gear now that's still read. No hardware or settings IDs are needed for that.
CREATE TABLE gear_chosen_again (
    org_id text NOT NULL REFERENCES organizations,
    deleted_gear_id text NOT NULL,
    PRIMARY KEY (org_id, deleted_gear_id)
);
GRANT SELECT, INSERT ON gear_chosen_again TO panoptes_app;

-- Look up candidates by the few things that can identify an answer, before counting any ports.
CREATE INDEX deleted_gear_hardware ON deleted_gear USING gin (macs, engine_ids, serial_numbers, records);

-- +goose StatementBegin
-- One card can move. A manufacturer can also give an entire model one serial number.
CREATE FUNCTION gear_by_hardware(p_org text, p_engines bytea[], p_ports macaddr[], p_serials text[])
RETURNS SETOF text
LANGUAGE sql STABLE ROWS 1 SET search_path = pg_catalog, pg_temp
AS $$
    SELECT g.deleted_gear_id FROM public.deleted_gear g
    WHERE g.org_id = p_org AND (
        -- An engine comes along with a configuration. A replacement that got the one of the old switch has another serial number and other ports.
        -- If at least one of them says no serial number, several ports on both sides say as much.
        g.engine_ids && p_engines AND (g.serial_numbers && p_serials OR g.macs && p_ports
            OR (cardinality(g.serial_numbers) = 0 OR coalesce(cardinality(p_serials), 0) = 0) AND (cardinality(g.macs) < 2
                OR (SELECT count(DISTINCT m) < 2 FROM unnest(p_ports) m
                    WHERE m <> '00:00:00:00:00:00' AND m & '03:00:00:00:00:00'::macaddr = '00:00:00:00:00:00'::macaddr)))
        OR g.macs && p_ports AND cardinality(p_ports) > 0 AND
            (SELECT count(DISTINCT m) >= 2 FROM unnest(p_ports) m WHERE m = ANY (g.macs))
        OR g.serial_numbers && p_serials AND (cardinality(g.macs) < 2 OR g.macs && p_ports
            OR NOT (cardinality(p_ports) > 0 AND
                (SELECT count(DISTINCT m) >= 2 FROM unnest(p_ports) m
                    WHERE m <> '00:00:00:00:00:00' AND m & '03:00:00:00:00:00'::macaddr = '00:00:00:00:00:00'::macaddr))))
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION gear_by_hardware(text, bytea[], macaddr[], text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gear_by_hardware(text, bytea[], macaddr[], text[]) TO panoptes_app;

-- +goose StatementBegin
-- Which of those it is that's at an address of a management network, by whatever is known of it: who has the address, which engine answers,
-- which ports and chassis serial numbers it has said that it has. For something in the settings, p_record is what it is there. A deleted switch
-- is read again only once its row is gone. This is the one place that says so, for the list, for hand-overs, for the configs of eyes and for
-- whoever gives something that has answered its place.
CREATE FUNCTION gear_deleted(p_org text, p_space text, p_ip inet, p_mac macaddr, p_engine bytea, p_ports macaddr[], p_serials text[], p_record text DEFAULT NULL)
RETURNS SETOF text
LANGUAGE sql STABLE ROWS 1 SET search_path = pg_catalog, pg_temp
AS $$
    SELECT g.deleted_gear_id
        FROM public.deleted_gear g WHERE g.org_id = p_org AND (
            g.records && ARRAY[p_record]
            -- A card can have moved to another switch. If that's in the settings, in service and not displaced, and lists it, it's that one's now.
            -- What a restore has brought back lists its own, and isn't another one.
            OR g.macs && ARRAY[p_mac] AND NOT EXISTS (SELECT 1 FROM public.infrastructure_interfaces i JOIN public.infrastructure_devices d USING (org_id, infrastructure_device_id)
                WHERE i.org_id = p_org AND i.mac = p_mac AND d.out_of_service_at IS NULL AND d.displaced_at IS NULL AND d.infrastructure_device_id <> ALL (g.records)))
    UNION
    -- By where it was. Eyes' configs don't ask for that, and the index is no help with it.
    SELECT g.deleted_gear_id
        FROM public.deleted_gear g WHERE p_ip IS NOT NULL AND g.org_id = p_org AND (
            -- A bare address (no MAC known) only counts while one side's engine isn't known, or they match:
            -- a successor with another engine isn't deleted (a factory reset is still caught by serial numbers and ports in leftAlone).
            p_space || ' ' || host(p_ip) = ANY (g.addresses) AND (cardinality(g.engine_ids) = 0 OR p_engine IS NULL OR length(p_engine) = 0 OR p_engine = ANY (g.engine_ids))
            -- A made-up MAC address only counts together with its address space and address.
            OR p_mac IS NOT NULL AND p_space || ' ' || host(p_ip) || ' ' || p_mac::text = ANY (g.addresses))
    UNION
    SELECT * FROM public.gear_by_hardware(p_org,
        CASE WHEN p_mac IS NULL OR p_mac & '02:00:00:00:00:00'::macaddr <> '00:00:00:00:00:00'::macaddr
            OR cardinality(p_ports) > 0 OR cardinality(p_serials) > 0 THEN ARRAY[p_engine] ELSE '{}'::bytea[] END,
        p_ports, p_serials)
    WHERE length(p_engine) > 0 OR cardinality(p_ports) > 0 OR cardinality(p_serials) > 0
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION gear_deleted(text, text, inet, macaddr, bytea, macaddr[], text[], text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gear_deleted(text, text, inet, macaddr, bytea, macaddr[], text[], text) TO panoptes_app;

-- What a login was tried on stays known for 90 days, or one that a device has turned down would be tried on it once more. What the device said about
-- itself goes when it's deleted. That's in internal/ingest/deletion/stores.go too.
INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
    ('gear_tries', 'changes', 0, $q$t.state <> 'trying' AND (t.mac IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM macs m WHERE m.mac = t.mac AND (m.address_space_id = t.address_space_id
		OR m.address_space_id = '' AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.address_space_id = t.address_space_id))))$q$, $q$system_name = '', serial_numbers = '{}', port_macs = '{}', own_addresses = '{}', engine_id = '', why = ''$q$)
    ON CONFLICT (table_name, fate) DO UPDATE SET place = EXCLUDED.place, condition = EXCLUDED.condition, changes = EXCLUDED.changes;

-- +goose StatementBegin
-- A rollback with the same data format keeps the database at its newer schema.
CREATE FUNCTION leave_deleted_gear() RETURNS void
LANGUAGE sql SET search_path = public, pg_temp
AS $$
-- What has answered and was recognized is still in the settings, and only this version keeps its login back.
UPDATE infrastructure_devices SET out_of_service_at = now() WHERE by_network AND out_of_service_at IS NULL
    AND (org_id, infrastructure_device_id) IN (SELECT g.org_id, unnest(g.records) FROM deleted_gear g);

-- Keep deleted switches as left alone in each management network before the table goes.
INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, engine_id, wanted, as_new, despite, chosen_at, chosen_by)
-- Two deletions can describe the same port, and several addresses with a made-up MAC become one choice.
SELECT DISTINCT ON (1, 2, 3) g.org_id, n.management_network_id, m.mac::text, set_masklen(network(n.cidr), 32), m.mac, g.engine_ids[1], 'leave', false, '{}', g.deleted_at, g.deleted_by
FROM deleted_gear g
JOIN management_networks n ON n.org_id = g.org_id
CROSS JOIN unnest(g.macs) m (mac)
WHERE family(n.cidr) = 4
ORDER BY 1, 2, 3, g.deleted_at DESC, g.deleted_gear_id DESC
ON CONFLICT (org_id, management_network_id, about) DO UPDATE SET wanted = 'leave', as_new = false, despite = '{}',
    ip = EXCLUDED.ip, mac = EXCLUDED.mac, engine_id = EXCLUDED.engine_id, chosen_at = EXCLUDED.chosen_at, chosen_by = EXCLUDED.chosen_by
WHERE gear_choices.chosen_at <= EXCLUDED.chosen_at;

INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, engine_id, wanted, as_new, despite, chosen_at, chosen_by)
SELECT DISTINCT ON (1, 2, 3) g.org_id, n.management_network_id, coalesce(nullif(split_part(a.at, ' ', 3), ''), split_part(a.at, ' ', 2)),
    split_part(a.at, ' ', 2)::inet, nullif(split_part(a.at, ' ', 3), '')::macaddr, g.engine_ids[1], 'leave', false, '{}', g.deleted_at, g.deleted_by
FROM deleted_gear g
CROSS JOIN unnest(g.addresses) a (at)
JOIN management_networks n ON n.org_id = g.org_id AND n.address_space_id = split_part(a.at, ' ', 1) AND n.cidr >>= split_part(a.at, ' ', 2)::inet
WHERE family(split_part(a.at, ' ', 2)::inet) = 4
ORDER BY 1, 2, 3, g.deleted_at DESC, g.deleted_gear_id DESC
ON CONFLICT (org_id, management_network_id, about) DO UPDATE SET wanted = 'leave', as_new = false, despite = '{}',
    ip = EXCLUDED.ip, mac = EXCLUDED.mac, engine_id = EXCLUDED.engine_id, chosen_at = EXCLUDED.chosen_at, chosen_by = EXCLUDED.chosen_by
WHERE gear_choices.chosen_at <= EXCLUDED.chosen_at;

$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION leave_deleted_gear() FROM PUBLIC;

-- +goose Down
SELECT leave_deleted_gear();
DROP FUNCTION leave_deleted_gear();
DROP TABLE gear_chosen_again;
DELETE FROM device_stores WHERE table_name = 'gear_tries';
DROP FUNCTION gear_deleted(text, text, inet, macaddr, bytea, macaddr[], text[], text);
DROP FUNCTION gear_by_hardware(text, bytea[], macaddr[], text[]);
DROP TABLE deleted_gear;
