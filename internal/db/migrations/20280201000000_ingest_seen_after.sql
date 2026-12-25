-- +goose Up

-- When an eye saw the MAC address for the first time after the device had stopped listing it. Two readings have to
-- follow that. What's known so far can only be later than the first time, so it waits for longer.
ALTER TABLE infrastructure_former_macs ADD COLUMN seen_at timestamptz;
UPDATE infrastructure_former_macs f SET seen_at = (SELECT min(s.last_at) FROM interface_sightings s
    WHERE s.org_id = f.org_id AND s.mac = f.mac AND s.last_at > f.gone_at);

-- ingest_whose_macs took over who answered where a device is polled as if an eye had seen it there, and before
-- anybody else. But a name or a router's cache had been enough for that, and it could be from before the device was
-- polled at another address. So those are taken back, and everyone goes by when they were really seen there.
DELETE FROM interface_sightings o USING infrastructure_state t JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
    WHERE (o.org_id, o.mac, o.address_space_id, o.ip) = (t.org_id, t.answered_mac, d.address_space_id, d.address);

INSERT INTO interface_sightings AS o (org_id, mac, address_space_id, ip, first_at, last_at)
    WITH polled AS (
        SELECT DISTINCT org_id, address_space_id, address AS ip FROM infrastructure_devices
    ), held AS (
        SELECT b.org_id, b.address_space_id, b.ip, b.mac, b.earlier_macs, min((s ->> 'first')::timestamptz) AS first_at, max((s ->> 'last')::timestamptz) AS last_at
        FROM polled JOIN (SELECT org_id, address_space_id, ip, mac, earlier_macs, sources, binding_id FROM bindings
            UNION ALL SELECT org_id, address_space_id, ip, mac, earlier_macs, sources, binding_id FROM binding_history WHERE closed_at > now() - interval '30 days') b USING (org_id, address_space_id, ip)
        CROSS JOIN jsonb_array_elements(b.sources) s
        WHERE b.mac IS NOT NULL AND s ->> 'method' IN ('arp_sweep', 'arp_refresh', 'ipv6_probe', 'neighbor_table', 'arp', 'nd', 'dhcp', 'dhcpv6')
            AND (s ->> 'last')::timestamptz > now() - interval '30 days'
        GROUP BY b.org_id, b.address_space_id, b.ip, b.mac, b.earlier_macs, b.binding_id
    ), seen AS (
        -- The log knows each MAC address by itself, for IPv4 and two weeks. Where one device had the address with
        -- several, the binding only knows when the first of them was seen, and the last one.
        SELECT l.org_id, l.mac, l.address_space_id, l.ip, l.seen_at AS first_at, l.seen_at AS last_at FROM polled JOIN sightings l USING (org_id, address_space_id, ip)
            WHERE EXISTS (SELECT 1 FROM held h WHERE (h.org_id, h.address_space_id, h.ip) = (l.org_id, l.address_space_id, l.ip) AND (l.mac = h.mac OR l.mac = ANY (h.earlier_macs)))
        UNION ALL SELECT org_id, mac, address_space_id, ip, CASE WHEN cardinality(earlier_macs) = 0 THEN first_at ELSE last_at END, last_at FROM held
    )
    SELECT s.org_id, s.mac, s.address_space_id, s.ip, min(s.first_at), max(s.last_at) FROM seen s
    WHERE EXISTS (SELECT 1 FROM infrastructure_interfaces i WHERE i.org_id = s.org_id AND i.mac = s.mac)
    GROUP BY 1, 2, 3, 4
    ON CONFLICT (org_id, mac, address_space_id, ip) DO UPDATE SET first_at = least(o.first_at, EXCLUDED.first_at), last_at = greatest(o.last_at, EXCLUDED.last_at);

-- +goose Down
ALTER TABLE infrastructure_former_macs DROP COLUMN seen_at;
