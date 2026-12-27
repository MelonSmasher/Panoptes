-- +goose Up
-- Gear that was put in by itself goes by what it calls itself, unless a person has typed a name for it.
SET LOCAL lock_timeout = '3s';

ALTER TABLE infrastructure_devices ADD COLUMN name_by_hand boolean NOT NULL DEFAULT false;
GRANT UPDATE (name_by_hand) ON public.infrastructure_devices TO panoptes_app;

-- A name that a person typed stays, always. Existing rows that were added by hand, or whose name a user
-- changed in the log of changes, are marked as named by hand. Where the log can't tell how a row came to be,
-- its name stays too, except for systemd-resolved's four made-up names and for "<system_name> (<address>)",
-- which only a machine writes.
UPDATE infrastructure_devices d SET name_by_hand = true
WHERE NOT d.by_network OR d.was_by_hand
    OR EXISTS (SELECT 1 FROM audit_log a WHERE a.org_id = d.org_id AND a.object_kind = 'switch' AND a.object_id = d.infrastructure_device_id
        AND (a.action = 'switch.added' OR a.action = 'switch.changed' AND a.actor_kind = 'user' AND a.details ? 'name'))
    OR (
        NOT EXISTS (SELECT 1 FROM audit_log a WHERE a.org_id = d.org_id AND a.object_kind = 'switch' AND a.object_id = d.infrastructure_device_id
            AND a.action IN ('switch.read_by_itself', 'switch.read_by_press'))
        AND NOT EXISTS (SELECT 1 FROM infrastructure_snmp s WHERE s.org_id = d.org_id AND s.infrastructure_device_id = d.infrastructure_device_id AND s.first_look)
        AND NOT EXISTS (SELECT 1 FROM infrastructure_devices p WHERE p.org_id = d.org_id AND p.split_into = d.infrastructure_device_id)
        AND lower(rtrim(btrim(d.name), '.')) NOT IN ('_gateway', '_outbound', '_localdnsstub', '_localdnsproxy')
        AND NOT EXISTS (SELECT 1 FROM infrastructure_state t WHERE t.org_id = d.org_id AND t.infrastructure_device_id = d.infrastructure_device_id
            AND btrim(t.system_name) <> ''
            AND (d.name = btrim(t.system_name) || ' (' || host(d.address) || ')'
                OR char_length(btrim(t.system_name)) > 60 AND d.name = left(btrim(t.system_name), 59) || '… (' || host(d.address) || ')'))
    );

-- +goose Down
SET LOCAL lock_timeout = '3s';
ALTER TABLE infrastructure_devices DROP COLUMN name_by_hand;
