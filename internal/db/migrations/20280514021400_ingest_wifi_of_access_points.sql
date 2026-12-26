-- +goose Up
-- Starts from: function:device_wifi 7bad4f368a28
-- What an access point that's read says its Wi-Fi is called. A name is there once for each interface that has it.
CREATE TABLE infrastructure_wifi (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    name                     text        NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 32),
    -- The interface, as infrastructure_interfaces has it. Empty: it's not known.
    port                     text        NOT NULL,
    -- The access point can have other names that it hasn't said. Then this one is never the only one.
    more                     boolean     NOT NULL,
    -- Since when the access point has had just these names, on these interfaces.
    since                    timestamptz NOT NULL,
    read_at                  timestamptz NOT NULL,
    -- When it first had no names any more. If it has none the next time either, they go: it can just be starting.
    missing_since            timestamptz,
    PRIMARY KEY (org_id, infrastructure_device_id, name, port),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
);

-- Who says what a VLAN's Wi-Fi is called: sign-ins, access points, or both. Only the first says that a device isn't on it elsewhere.
ALTER TABLE wifi_learned ADD COLUMN signed boolean NOT NULL DEFAULT true, ADD COLUMN taught boolean NOT NULL DEFAULT false;
CREATE VIEW wifi_said AS
    SELECT org_id, site_id, vlan, name FROM wifi_names UNION SELECT org_id, site_id, vlan, name FROM wifi_learned WHERE signed;

-- Whether another access point than p_besides is on a port, as far as anybody knows. On a radio, that's one that's connected over Wi-Fi.
-- Then whoever is there can be on either.
CREATE FUNCTION another_access_point(p_org text, p_device text, p_port text, p_besides text) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT EXISTS (SELECT 1 FROM public.infrastructure_neighbors n WHERE p_device = p_besides AND n.org_id = p_org AND n.infrastructure_device_id = p_device
            AND n.port = p_port AND n.current AND 'wlan_access_point' = ANY (n.capabilities))
        OR EXISTS (SELECT 1 FROM public.locations l JOIN public.infrastructure_devices i ON i.org_id = p_org AND i.infrastructure_device_id = p_device
            JOIN public.device_macs m ON m.org_id = p_org AND m.mac = l.mac AND m.address_space_id IN ('', i.address_space_id)
            WHERE l.org_id = p_org AND l.infrastructure_device_id = p_device AND l.port = p_port AND l.current
                AND NOT EXISTS (SELECT 1 FROM public.infrastructure_devices b WHERE b.org_id = p_org AND b.infrastructure_device_id = p_besides AND b.device_id = m.device_id)
                AND (EXISTS (SELECT 1 FROM public.device_types_now t WHERE t.org_id = p_org AND t.device_id = m.device_id AND t.type = 'WAP')
                    OR EXISTS (SELECT 1 FROM public.infrastructure_devices a WHERE a.org_id = p_org AND a.device_id = m.device_id AND public.is_access_point(p_org, a.infrastructure_device_id))))
$$;

-- The names of Wi-Fi that somebody can be on who's connected through an access point: on one of its interfaces, or, if the port is
-- empty, somewhere behind it. complete is whether there are no others. The names are NULL if it doesn't say, if that interface isn't one
-- of its radios, or if another access point is connected there. The indexer and the api have to agree about that, so both of them ask this.
--
-- The names of radios are those that radioName in internal/classify/devices has.
CREATE FUNCTION wifi_of(p_org text, p_ap text, p_port text) RETURNS TABLE (names text[], complete boolean)
LANGUAGE sql STABLE
AS $$
    WITH w AS (SELECT x.name, x.port, x.more FROM public.infrastructure_wifi x WHERE x.org_id = p_org AND x.infrastructure_device_id = p_ap)
    SELECT array_agg(DISTINCT w.name COLLATE "C"), coalesce(NOT bool_or(w.more), false) FROM w
    WHERE p_port = '' OR (w.port = p_port
        -- It doesn't say which interface has the name, so that can be any radio, and no cable.
        OR w.port = '' AND NOT EXISTS (SELECT 1 FROM w o WHERE o.port = p_port)
            AND EXISTS (SELECT 1 FROM public.infrastructure_interfaces i WHERE i.org_id = p_org AND i.infrastructure_device_id = p_ap AND i.name = p_port
                AND (i.if_type = 71 OR i.name ~* '^(ra|rai|rax|rae|ath|wifi|wl|wlan|phy[0-9]+-ap|dot11radio)[0-9]'))) AND NOT public.another_access_point(p_org, p_ap, p_port, p_ap)
$$;

-- As before, but what only access points have taught about a VLAN takes no device's own sign-in away.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION device_wifi(p_org text, p_device text)
RETURNS TABLE (mac macaddr, name text, since timestamptz, last_at timestamptz, nas text, nas_address inet, is_now boolean, switch text, vlan integer)
LANGUAGE sql STABLE
AS $$
    WITH macs AS (SELECT DISTINCT m.mac FROM public.device_macs m WHERE m.org_id = p_org AND m.device_id = p_device
        -- Of an address that two devices have, nobody can tell which one has signed in.
        AND NOT EXISTS (SELECT 1 FROM public.device_macs o WHERE o.org_id = p_org AND o.mac = m.mac AND o.device_id <> p_device)),
    w AS (
        SELECT s.* FROM macs JOIN public.signin_wifi s ON s.org_id = p_org AND s.mac = macs.mac
        ORDER BY s.last_at DESC, s.number DESC, s.mac LIMIT 1),
    l AS (
        SELECT x.mac = w.mac AS its, x.vlan, i.site_id, x.infrastructure_device_id AS switch, x.port, x.since, x.current,
            CASE WHEN x.current THEN greatest(x.last_seen, f.forwarding_at) ELSE x.last_seen END AS until,
            EXISTS (SELECT 1 FROM public.wifi_called c WHERE c.org_id = p_org AND c.site_id = i.site_id AND c.vlan = x.vlan AND c.name = w.name) AS named,
            EXISTS (SELECT 1 FROM public.wifi_said c WHERE c.org_id = p_org AND c.site_id = i.site_id AND c.vlan = x.vlan AND c.name = w.name) AS said
        FROM w CROSS JOIN macs JOIN public.locations x ON x.org_id = p_org AND x.mac = macs.mac
        JOIN public.infrastructure_devices i ON i.org_id = p_org AND i.infrastructure_device_id = x.infrastructure_device_id
        LEFT JOIN public.infrastructure_state f ON f.org_id = p_org AND f.infrastructure_device_id = x.infrastructure_device_id),
    own AS (SELECT l.* FROM l CROSS JOIN w WHERE l.its AND l.until > w.last_at AND (l.current OR l.said OR l.until >= w.last_at + interval '10 minutes')),
    here AS (
        SELECT o.switch, o.vlan, o.named OR o.until >= w.last_at + interval '10 minutes' AS sure FROM own o CROSS JOIN w
        WHERE o.current AND CASE WHEN o.named OR o.vlan = 0
            -- The same VLAN can be on a cable, too.
            THEN o.since <= w.last_at OR public.at_access_point(p_org, o.switch, o.port)
                OR NOT EXISTS (SELECT 1 FROM public.wifi_seen s WHERE s.org_id = p_org AND s.mac = w.mac AND s.name = w.name AND s.at_access_point)
            ELSE o.since <= w.last_at
                -- Where it has been since then can still be among its places for about an hour.
                AND NOT EXISTS (SELECT 1 FROM l x WHERE x.its AND NOT x.current AND x.until > w.last_at AND x.vlan NOT IN (0, o.vlan))
                AND NOT EXISTS (SELECT 1 FROM public.location_history h LEFT JOIN public.infrastructure_devices i ON i.org_id = p_org AND i.infrastructure_device_id = h.infrastructure_device_id
                    WHERE h.org_id = p_org AND h.mac = w.mac AND h.ended_at > w.last_at AND h.last_seen > w.last_at AND h.vlan <> 0 AND (h.vlan <> o.vlan OR i.site_id <> o.site_id))
                AND (o.until < w.last_at + interval '10 minutes'
                    OR NOT EXISTS (SELECT 1 FROM public.wifi_said c WHERE c.org_id = p_org AND c.site_id = o.site_id AND c.name = w.name)) END
        ORDER BY o.named DESC, o.until DESC, o.vlan LIMIT 1)
    SELECT w.mac, w.name, w.since, w.last_at, w.nas, w.nas_address, r.is_now, h.switch, nullif(h.vlan, 0)
    FROM w CROSS JOIN LATERAL (SELECT EXISTS (SELECT 1 FROM public.devices d WHERE d.org_id = p_org AND d.device_id = p_device AND d.status NOT IN ('stale', 'retired', 'merged'))
        AND NOT EXISTS (SELECT 1 FROM macs JOIN public.signin_days d ON d.org_id = p_org AND d.mac = macs.mac
            WHERE d.port = 'Ethernet' AND d.last_at > w.last_at AND (d.kind <> 'hint' OR d.uncertain)
                -- In a dock, a laptop can stay on Wi-Fi with its other card.
                AND (d.mac = w.mac OR NOT EXISTS (SELECT 1 FROM own WHERE own.current AND own.until > d.last_at)))
        AND (NOT EXISTS (SELECT 1 FROM own) OR EXISTS (SELECT 1 FROM here))
        -- Another network card of the device has turned up somewhere else since this one was last seen.
        AND NOT EXISTS (SELECT 1 FROM l WHERE NOT l.its AND l.current AND l.since > greatest(w.last_at, (SELECT max(own.until) FROM own WHERE own.current))
            AND NOT (l.named AND public.at_access_point(p_org, l.switch, l.port))) AS is_now) r
    LEFT JOIN here h ON r.is_now AND h.sure
    WHERE NOT public.is_visitor(p_org, p_device)
$$;
-- +goose StatementEnd

GRANT SELECT, INSERT, UPDATE, DELETE ON infrastructure_wifi TO panoptes_app;
GRANT SELECT ON wifi_said TO panoptes_app;
GRANT EXECUTE ON FUNCTION another_access_point, wifi_of TO panoptes_app;

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION device_wifi(p_org text, p_device text)
RETURNS TABLE (mac macaddr, name text, since timestamptz, last_at timestamptz, nas text, nas_address inet, is_now boolean, switch text, vlan integer)
LANGUAGE sql STABLE
AS $$
    WITH macs AS (SELECT DISTINCT m.mac FROM public.device_macs m WHERE m.org_id = p_org AND m.device_id = p_device
        -- Of an address that two devices have, nobody can tell which one has signed in.
        AND NOT EXISTS (SELECT 1 FROM public.device_macs o WHERE o.org_id = p_org AND o.mac = m.mac AND o.device_id <> p_device)),
    w AS (
        SELECT s.* FROM macs JOIN public.signin_wifi s ON s.org_id = p_org AND s.mac = macs.mac
        ORDER BY s.last_at DESC, s.number DESC, s.mac LIMIT 1),
    l AS (
        SELECT x.mac = w.mac AS its, x.vlan, i.site_id, x.infrastructure_device_id AS switch, x.port, x.since, x.current,
            CASE WHEN x.current THEN greatest(x.last_seen, f.forwarding_at) ELSE x.last_seen END AS until,
            EXISTS (SELECT 1 FROM public.wifi_called c WHERE c.org_id = p_org AND c.site_id = i.site_id AND c.vlan = x.vlan AND c.name = w.name) AS named
        FROM w CROSS JOIN macs JOIN public.locations x ON x.org_id = p_org AND x.mac = macs.mac
        JOIN public.infrastructure_devices i ON i.org_id = p_org AND i.infrastructure_device_id = x.infrastructure_device_id
        LEFT JOIN public.infrastructure_state f ON f.org_id = p_org AND f.infrastructure_device_id = x.infrastructure_device_id),
    own AS (SELECT l.* FROM l CROSS JOIN w WHERE l.its AND l.until > w.last_at AND (l.current OR l.named OR l.until >= w.last_at + interval '10 minutes')),
    here AS (
        SELECT o.switch, o.vlan, o.named OR o.until >= w.last_at + interval '10 minutes' AS sure FROM own o CROSS JOIN w
        WHERE o.current AND CASE WHEN o.named OR o.vlan = 0
            -- The same VLAN can be on a cable, too.
            THEN o.since <= w.last_at OR public.at_access_point(p_org, o.switch, o.port)
                OR NOT EXISTS (SELECT 1 FROM public.wifi_seen s WHERE s.org_id = p_org AND s.mac = w.mac AND s.name = w.name AND s.at_access_point)
            ELSE o.since <= w.last_at
                -- Where it has been since then can still be among its places for about an hour.
                AND NOT EXISTS (SELECT 1 FROM l x WHERE x.its AND NOT x.current AND x.until > w.last_at AND x.vlan NOT IN (0, o.vlan))
                AND NOT EXISTS (SELECT 1 FROM public.location_history h LEFT JOIN public.infrastructure_devices i ON i.org_id = p_org AND i.infrastructure_device_id = h.infrastructure_device_id
                    WHERE h.org_id = p_org AND h.mac = w.mac AND h.ended_at > w.last_at AND h.last_seen > w.last_at AND h.vlan <> 0 AND (h.vlan <> o.vlan OR i.site_id <> o.site_id))
                AND (o.until < w.last_at + interval '10 minutes'
                    OR NOT EXISTS (SELECT 1 FROM public.wifi_called c WHERE c.org_id = p_org AND c.site_id = o.site_id AND c.name = w.name)) END
        ORDER BY o.named DESC, o.until DESC, o.vlan LIMIT 1)
    SELECT w.mac, w.name, w.since, w.last_at, w.nas, w.nas_address, r.is_now, h.switch, nullif(h.vlan, 0)
    FROM w CROSS JOIN LATERAL (SELECT EXISTS (SELECT 1 FROM public.devices d WHERE d.org_id = p_org AND d.device_id = p_device AND d.status NOT IN ('stale', 'retired', 'merged'))
        AND NOT EXISTS (SELECT 1 FROM macs JOIN public.signin_days d ON d.org_id = p_org AND d.mac = macs.mac
            WHERE d.port = 'Ethernet' AND d.last_at > w.last_at AND (d.kind <> 'hint' OR d.uncertain)
                -- In a dock, a laptop can stay on Wi-Fi with its other card.
                AND (d.mac = w.mac OR NOT EXISTS (SELECT 1 FROM own WHERE own.current AND own.until > d.last_at)))
        AND (NOT EXISTS (SELECT 1 FROM own) OR EXISTS (SELECT 1 FROM here))
        -- Another network card of the device has turned up somewhere else since this one was last seen.
        AND NOT EXISTS (SELECT 1 FROM l WHERE NOT l.its AND l.current AND l.since > greatest(w.last_at, (SELECT max(own.until) FROM own WHERE own.current))
            AND NOT (l.named AND public.at_access_point(p_org, l.switch, l.port))) AS is_now) r
    LEFT JOIN here h ON r.is_now AND h.sure
    WHERE NOT public.is_visitor(p_org, p_device)
$$;
-- +goose StatementEnd
DROP FUNCTION wifi_of;
DROP FUNCTION another_access_point;
DROP VIEW wifi_said;
DELETE FROM wifi_learned WHERE NOT signed;
ALTER TABLE wifi_learned DROP COLUMN signed, DROP COLUMN taught;
DROP TABLE infrastructure_wifi;
