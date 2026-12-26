-- +goose Up
-- Which Wi-Fi is in which VLAN, from devices that signed in to one while a switch had them in a VLAN. A switch only knows the
-- VLAN, and a sign-in only the name. Nobody has to type anything for this.
CREATE TABLE wifi_seen (
    org_id          text        NOT NULL,
    mac             macaddr     NOT NULL,
    site_id         text        NOT NULL,
    vlan            integer     NOT NULL CHECK (vlan BETWEEN 1 AND 4094),
    name            text        NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 32),
    -- Who has reported the last of these sign-ins. What followed from a server's reports goes with it.
    server_id       text        NOT NULL,
    -- The first and the last sign-in that a place was found for.
    first_at        timestamptz NOT NULL,
    last_at         timestamptz NOT NULL,
    -- There was an access point on the port, as far as anybody knew.
    at_access_point boolean     NOT NULL,
    PRIMARY KEY (org_id, mac, site_id, vlan, name),
    FOREIGN KEY (org_id, server_id) REFERENCES signin_servers ON DELETE CASCADE,
    FOREIGN KEY (org_id, site_id) REFERENCES sites ON DELETE CASCADE
);
CREATE INDEX wifi_seen_vlan ON wifi_seen (org_id, site_id, vlan, name);
CREATE INDEX wifi_seen_server ON wifi_seen (org_id, server_id);
CREATE INDEX wifi_seen_age ON wifi_seen (last_at);

-- What counts of that. Package wifi works it out anew every ten minutes: there are the rules.
CREATE TABLE wifi_learned (
    org_id  text    NOT NULL,
    site_id text    NOT NULL,
    vlan    integer NOT NULL CHECK (vlan BETWEEN 1 AND 4094),
    name    text    NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 32),
    PRIMARY KEY (org_id, site_id, vlan, name),
    FOREIGN KEY (org_id, site_id) REFERENCES sites ON DELETE CASCADE
);

-- All names that a VLAN's Wi-Fi has: what people have said, and what sign-ins have. This is what devices without a sign-in of
-- their own go by.
CREATE VIEW wifi_called AS
    SELECT org_id, site_id, vlan, name FROM wifi_names UNION SELECT org_id, site_id, vlan, name FROM wifi_learned;

-- What the search index was last told about each VLAN, for finding out whom to index again.
CREATE TABLE wifi_told (
    org_id  text    NOT NULL,
    site_id text    NOT NULL,
    vlan    integer NOT NULL,
    names   text[]  NOT NULL,
    PRIMARY KEY (org_id, site_id, vlan),
    FOREIGN KEY (org_id, site_id) REFERENCES sites ON DELETE CASCADE
);
-- The same for a device's own sign-ins: the name, or nothing if it isn't on that Wi-Fi any more. NULL: nothing yet.
ALTER TABLE signin_wifi ADD COLUMN told text;

-- Whether devices on a port of a polled device are connected through an access point, or can be. announced_on_port decides that. On most
-- ports nobody announces themselves, so it's only asked about those where somebody does, or where another polled device's address is.
-- On a LAG that two switches share, the other one may have heard it.
CREATE FUNCTION at_access_point(p_org text, p_switch text, p_port text) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT coalesce(public.is_access_point(p_org, p_switch), false)
        OR (EXISTS (SELECT 1 FROM public.infrastructure_neighbors n WHERE n.org_id = p_org AND n.infrastructure_device_id = p_switch AND n.current
                AND (n.port = p_port OR n.port IN (SELECT i.name FROM public.infrastructure_interfaces i WHERE i.org_id = p_org AND i.infrastructure_device_id = p_switch AND i.lag = p_port)))
            OR EXISTS (SELECT 1 FROM public.infrastructure_interfaces i WHERE i.org_id = p_org AND i.infrastructure_device_id = p_switch AND i.name = p_port AND i.twin_device IS NOT NULL)
            OR EXISTS (SELECT 1 FROM public.infrastructure_state s, jsonb_each(s.carries) c WHERE s.org_id = p_org AND s.infrastructure_device_id = p_switch AND c.value ? p_port))
        AND EXISTS (SELECT 1 FROM public.announced_on_port(p_org, p_switch, p_port, NULL) a WHERE a.access_point)
$$;

-- Which Wi-Fi a device has signed in to last, and whether it's on it now, as far as anybody can tell. There's one row, or none if it
-- never did. The indexer and the api have to agree about that, so both of them ask this. A visitor has none.
--
-- Only what a switch has seen since the sign-in says anything about it. Where the device is now, it's on that Wi-Fi if the VLAN is
-- one of that Wi-Fi's. In any other, it is if it was there before it signed in, and nothing says that it has left since: the next
-- Wi-Fi may be one without sign-ins, so a device that turns up in a VLAN with no name, or with another, isn't on the old one.
--
-- Switches keep a device in the old VLAN for some minutes, so for the first ten, an old place is no sign of anything.
--
-- switch and vlan are where it's on that Wi-Fi. They're NULL if no switch says so, or none for sure.
CREATE FUNCTION device_wifi(p_org text, p_device text)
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

GRANT SELECT, INSERT, UPDATE, DELETE ON wifi_seen, wifi_learned, wifi_told TO panoptes_app;
GRANT SELECT ON wifi_called TO panoptes_app;
GRANT EXECUTE ON FUNCTION at_access_point, device_wifi TO panoptes_app;
INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
    ('wifi_seen', 'goes', 0, 't.mac IN (SELECT mac FROM macs)', '');

-- +goose Down
DELETE FROM device_stores WHERE table_name = 'wifi_seen';
DROP FUNCTION device_wifi;
DROP FUNCTION at_access_point;
ALTER TABLE signin_wifi DROP COLUMN told;
DROP TABLE wifi_told;
DROP VIEW wifi_called;
DROP TABLE wifi_learned;
DROP TABLE wifi_seen;
