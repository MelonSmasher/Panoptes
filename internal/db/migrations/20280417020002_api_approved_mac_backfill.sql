-- Backfill approved_macs for existing SNMPv2c devices only from the uncontested, non-merged IPv4
-- binding active at their last good SNMP answer. Checks bindings first and only touches
-- binding_history when unmatched; runs outside the DDL migration transaction.

-- +goose Up
SET LOCAL lock_timeout = '3s';

UPDATE infrastructure_snmp s
SET approved_macs = ARRAY[m.mac]
FROM (
    SELECT d.org_id, d.infrastructure_device_id,
        coalesce(
            (SELECT b.mac FROM bindings b
             WHERE b.org_id = d.org_id AND b.address_space_id = d.address_space_id AND b.ip = d.address
                 AND b.mac IS NOT NULL AND NOT b.contested
                 AND (b.mac & '01:00:00:00:00:00'::macaddr) = '00:00:00:00:00:00'::macaddr
                 AND b.mac <> '00:00:00:00:00:00'::macaddr
                 AND (b.close_reason IS NULL OR b.close_reason NOT IN ('contested', 'merged'))
                 AND family(b.ip) = 4
                 AND b.opened_at <= st.answered_at AND (b.closed_at IS NULL OR b.closed_at >= st.answered_at)
                 AND (
                     NOT (jsonb_array_length(b.sources) > 0 AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(b.sources) src WHERE src ->> 'method' <> 'snmp_addresses'))
                     OR EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = d.org_id AND r.address_space_id = d.address_space_id AND r.kind = 'attached' AND r.cidr >>= d.address)
                 )
             ORDER BY b.opened_at DESC
             LIMIT 1),
            (SELECT bh.mac FROM binding_history bh
             WHERE bh.org_id = d.org_id AND bh.address_space_id = d.address_space_id AND bh.ip = d.address
                 AND bh.mac IS NOT NULL
                 AND (bh.mac & '01:00:00:00:00:00'::macaddr) = '00:00:00:00:00:00'::macaddr
                 AND bh.mac <> '00:00:00:00:00:00'::macaddr
                 AND bh.close_reason NOT IN ('contested', 'merged')
                 AND family(bh.ip) = 4
                 AND bh.opened_at <= st.answered_at AND bh.closed_at >= st.answered_at
                 AND (
                     NOT (jsonb_array_length(bh.sources) > 0 AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(bh.sources) src WHERE src ->> 'method' <> 'snmp_addresses'))
                     OR EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = d.org_id AND r.address_space_id = d.address_space_id AND r.kind = 'attached' AND r.cidr >>= d.address)
                 )
             ORDER BY bh.opened_at DESC
             LIMIT 1)
        ) AS mac
    FROM infrastructure_devices d
    JOIN infrastructure_state st ON st.org_id = d.org_id AND st.infrastructure_device_id = d.infrastructure_device_id
    JOIN infrastructure_snmp sn ON sn.org_id = d.org_id AND sn.infrastructure_device_id = d.infrastructure_device_id
    WHERE sn.version <> 'v3' AND cardinality(sn.approved_macs) = 0
        AND NOT EXISTS (SELECT 1 FROM addresses n WHERE n.org_id = d.org_id AND n.address_space_id = d.address_space_id AND n.ip = d.address AND n.contest_until IS NOT NULL)
        AND NOT EXISTS (SELECT 1 FROM bindings cb WHERE cb.org_id = d.org_id AND cb.address_space_id = d.address_space_id AND cb.ip = d.address AND cb.closed_at IS NULL AND cb.contested)
) m
WHERE s.org_id = m.org_id AND s.infrastructure_device_id = m.infrastructure_device_id AND m.mac IS NOT NULL;

-- +goose Down
-- Backfill only; the previous migration drops approved_macs.
SELECT 1;
