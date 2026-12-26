-- Last-known scanned services per device, address space and address family, so a device that loses its
-- address or moves keeps its software (and vulnerabilities) until a complete scan settles otherwise.

-- +goose Up
SET LOCAL lock_timeout = '3s';

CREATE TABLE device_last_scans (
    org_id           text        NOT NULL,
    device_id        text        NOT NULL,
    address_space_id text        NOT NULL,
    family           smallint    NOT NULL CHECK (family IN (4, 6)),
    scanned_at       timestamptz NOT NULL,
    empty            boolean     NOT NULL DEFAULT false,
    settled_ips      inet[]      NOT NULL DEFAULT '{}',
    -- false if no scan of the device ever got through. Then this is what was found at addresses that it has lost.
    complete         boolean     NOT NULL DEFAULT true,
    PRIMARY KEY (org_id, device_id, address_space_id, family),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces ON DELETE CASCADE,
    FOREIGN KEY (org_id, device_id) REFERENCES devices ON DELETE CASCADE
);
GRANT SELECT, INSERT, UPDATE, DELETE ON device_last_scans TO panoptes_app;

CREATE TABLE device_last_services (
    org_id           text        NOT NULL,
    device_id        text        NOT NULL,
    address_space_id text        NOT NULL,
    family           smallint    NOT NULL CHECK (family IN (4, 6)),
    ip               inet        NOT NULL,
    transport        text        NOT NULL CHECK (transport IN ('tcp', 'udp')),
    port             integer     NOT NULL CHECK (port BETWEEN 1 AND 65535),
    protocol         text        NOT NULL DEFAULT '',
    product          text        NOT NULL DEFAULT '',
    version          text        NOT NULL DEFAULT '',
    cpes             text[]      NOT NULL DEFAULT '{}',
    os               text        NOT NULL DEFAULT '',
    -- Only the lines that vulnerability matching and evidence need, never whole web pages.
    data             text        NOT NULL DEFAULT '',
    -- What else of the panoptes.enrich.v1.Service says how to compare it, such as whether a proxy passes it on: see
    -- proxies.Signs. NULL: it's no web server with software.
    signs            bytea,
    -- It still has the whole service, from the upgrade that made this table, until results has cut it down.
    signs_whole      boolean     NOT NULL DEFAULT false,
    worker_id        text        NOT NULL DEFAULT '',
    first_seen       timestamptz NOT NULL,
    since            timestamptz NOT NULL,
    last_seen        timestamptz NOT NULL,
    PRIMARY KEY (org_id, device_id, address_space_id, family, ip, transport, port),
    FOREIGN KEY (org_id, device_id, address_space_id, family) REFERENCES device_last_scans ON DELETE CASCADE,
    FOREIGN KEY (org_id, device_id) REFERENCES devices ON DELETE CASCADE,
    CHECK (family(ip) = family),
    CHECK (masklen(ip) = CASE family(ip) WHEN 4 THEN 32 ELSE 128 END),
    CHECK (last_seen >= first_seen AND since >= first_seen)
);
CREATE INDEX device_last_services_whole ON device_last_services (org_id) WHERE signs_whole;
GRANT SELECT, INSERT, UPDATE, DELETE ON device_last_services TO panoptes_app;

-- The one place that decides whether what a device was last known to run counts, or its active_services, for each
-- address space and address family. in_use says that it's the former. There's one row for each: of a device and
-- all that was merged into it, the newest complete scan wins, or else the newest of what's left of cut-short ones.
--
-- What's last known counts unless the device still has all of the addresses that the scan was about, and has had
-- them since. Two kinds of rows only fill a gap, and give way to services that are known better:
--   * complete = false, from a device that no scan ever got through. It gives way to any services that the device
--     still has at an address, also at its last one, once it's gone.
--   * empty and without addresses, from a device that was scanned somewhere else since. That's only about what was
--     there before, so it gives way to an address that the device has got there again.
-- And a part that was merged into a device never hides what the device itself has at another address.
--
-- Keep the lookups tied to one device or address with OFFSET 0. Before ANALYZE, a join on the
-- organization alone can otherwise read every header and binding for every device on a page.
CREATE VIEW device_last_scans_now WITH (security_invoker = true) AS
    SELECT d.org_id, d.device_id, l.device_id AS source_device_id, l.address_space_id, l.family,
        l.scanned_at, l.empty, l.settled_ips, l.complete,
        (NOT l.complete OR cardinality(l.settled_ips) = 0 OR NOT (l.settled_ips <@ ARRAY(
            SELECT b.ip FROM (
                SELECT d.device_id AS part_id
                UNION ALL
                SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = d.org_id AND a.new_device_id = d.device_id
            ) o
            CROSS JOIN LATERAL (
                SELECT * FROM bindings
                WHERE org_id = d.org_id AND device_id = o.part_id
                OFFSET 0
            ) b
            WHERE b.address_space_id = l.address_space_id AND b.closed_at IS NULL AND NOT b.contested AND b.opened_at <= l.scanned_at
        )))
        AND NOT EXISTS (
            SELECT 1 FROM (
                SELECT d.device_id AS part_id
                UNION ALL
                SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = d.org_id AND a.new_device_id = d.device_id
            ) o
            CROSS JOIN LATERAL (
                SELECT * FROM bindings
                WHERE org_id = d.org_id AND device_id = o.part_id
                OFFSET 0
            ) b
            WHERE b.address_space_id = l.address_space_id AND family(b.ip) = l.family
                AND CASE
                    WHEN NOT l.complete THEN b.closed_at IS NOT NULL OR NOT b.contested
                    WHEN cardinality(l.settled_ips) = 0 THEN b.opened_at > l.scanned_at AND (b.closed_at IS NOT NULL OR NOT b.contested)
                    ELSE b.closed_at IS NULL AND NOT b.contested AND NOT b.ip = ANY (l.settled_ips)
                        AND (l.device_id <> d.device_id OR b.device_id <> d.device_id)
                END
                AND EXISTS (
                    SELECT 1 FROM active_services s
                    WHERE s.org_id = b.org_id AND s.address_space_id = b.address_space_id AND s.ip = b.ip AND s.generation = b.generation
                    OFFSET 0
                )
        ) AS in_use
    FROM devices d
    CROSS JOIN LATERAL (
        SELECT DISTINCT ON (h.address_space_id, h.family)
            h.device_id, h.address_space_id, h.family, h.scanned_at, h.empty, h.settled_ips, h.complete
        FROM (
            SELECT d.device_id AS part_id
            UNION ALL
            SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = d.org_id AND a.new_device_id = d.device_id
        ) p
        CROSS JOIN LATERAL (
            SELECT * FROM device_last_scans
            WHERE org_id = d.org_id AND device_id = p.part_id
            OFFSET 0
        ) h
        ORDER BY h.address_space_id, h.family, h.complete DESC, h.scanned_at DESC, (h.device_id = d.device_id) DESC, h.device_id
    ) l
    WHERE d.status IN ('active', 'stale');
GRANT SELECT ON device_last_scans_now TO panoptes_app;

CREATE VIEW device_last_services_now WITH (security_invoker = true) AS
    SELECT h.org_id, h.device_id, h.address_space_id, h.family, h.scanned_at, h.settled_ips, h.complete, h.in_use,
        s.ip, s.transport, s.port, s.protocol, s.product, s.version, s.cpes, s.os, s.data, s.signs, s.worker_id,
        s.first_seen, s.since, s.last_seen
    FROM device_last_scans_now h
    JOIN device_last_services s
        ON NOT h.empty
       AND s.org_id = h.org_id AND s.device_id = h.source_device_id
       AND s.address_space_id = h.address_space_id AND s.family = h.family;
GRANT SELECT ON device_last_services_now TO panoptes_app;

-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
            ('device_last_scans', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
            ('device_last_services', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$)
        ON CONFLICT DO NOTHING;
    END IF;
END $do$;
-- +goose StatementEnd

-- Backfill from currently held active_services so devices that move right after an upgrade already have
-- a snapshot.
INSERT INTO device_last_scans (org_id, device_id, address_space_id, family, scanned_at, empty, settled_ips, complete)
SELECT h.org_id, h.device_id, s.address_space_id, family(s.ip)::smallint, max(s.last_seen), false,
    array_agg(DISTINCT s.ip ORDER BY s.ip), true
FROM active_services s
JOIN service_holders h USING (org_id, address_space_id, ip, generation)
JOIN devices d ON d.org_id = h.org_id AND d.device_id = h.device_id AND d.status IN ('active', 'stale')
GROUP BY h.org_id, h.device_id, s.address_space_id, family(s.ip)
ON CONFLICT DO NOTHING;

INSERT INTO device_last_services (org_id, device_id, address_space_id, family, ip, transport, port,
    protocol, product, version, cpes, os, data, signs, signs_whole, worker_id, first_seen, since, last_seen)
SELECT DISTINCT ON (h.org_id, h.device_id, s.address_space_id, family(s.ip), s.ip, s.transport, s.port)
    h.org_id, h.device_id, s.address_space_id, family(s.ip)::smallint, s.ip, s.transport, s.port,
    s.protocol, s.product, s.version, s.cpes, s.os, left(split_part(split_part(s.data, E'\r\n\r\n', 1), E'\n\n', 1), 1024),
    CASE WHEN s.protocol = 'http' AND (s.cpes <> '{}' OR s.os <> '') THEN s.service END, s.protocol = 'http' AND (s.cpes <> '{}' OR s.os <> ''),
    s.worker_id, s.first_seen, s.since, s.last_seen
FROM active_services s
JOIN service_holders h USING (org_id, address_space_id, ip, generation)
JOIN devices d ON d.org_id = h.org_id AND d.device_id = h.device_id AND d.status IN ('active', 'stale')
ORDER BY h.org_id, h.device_id, s.address_space_id, family(s.ip), s.ip, s.transport, s.port, h.closed_at DESC NULLS FIRST
ON CONFLICT DO NOTHING;

-- When two devices that both hold open bindings in the same (space, family) are merged (two NICs of
-- one host), union the merged part's open settled addresses and services onto the survivor's snapshot
-- while leaving the merged part's own snapshot untouched for undo. Closed pre-merge snapshots are never
-- unioned, so history from different times is never combined.
-- +goose StatementBegin
CREATE FUNCTION last_scans_merge_open_nics() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    WITH pairs AS MATERIALIZED (
        SELECT DISTINCT a.org_id, a.old_device_id, a.new_device_id, lo.address_space_id, lo.family,
            lo.scanned_at AS old_scanned_at, ln.scanned_at AS new_scanned_at,
            ARRAY(
                SELECT DISTINCT ip FROM unnest(lo.settled_ips) AS u(ip)
                WHERE NOT (u.ip = ANY(ln.settled_ips)) AND EXISTS (
                    SELECT 1 FROM public.bindings b
                    WHERE b.org_id = a.org_id AND b.address_space_id = lo.address_space_id
                      AND b.ip = u.ip AND b.device_id IN (a.old_device_id, a.new_device_id)
                      AND b.closed_at IS NULL AND NOT b.contested
                )
                ORDER BY ip
            ) AS open_old_ips
        FROM new_rows a
        JOIN public.device_last_scans lo ON lo.org_id = a.org_id AND lo.device_id = a.old_device_id AND lo.complete
        JOIN public.device_last_scans ln ON ln.org_id = a.org_id AND ln.device_id = a.new_device_id
            AND ln.address_space_id = lo.address_space_id AND ln.family = lo.family AND ln.complete
        WHERE EXISTS (
            SELECT 1 FROM public.bindings b
            WHERE b.org_id = a.org_id AND b.address_space_id = ln.address_space_id AND family(b.ip) = ln.family
              AND b.device_id = a.new_device_id AND b.closed_at IS NULL AND NOT b.contested
        )
    ),
    valid AS MATERIALIZED (
        SELECT * FROM pairs WHERE cardinality(open_old_ips) > 0
    ),
    grouped AS (
        SELECT v.org_id, v.new_device_id, v.address_space_id, v.family,
            max(v.old_scanned_at) AS max_old_scanned_at,
            array_agg(DISTINCT ip ORDER BY ip) AS all_open_old_ips,
            bool_or(EXISTS (
                SELECT 1 FROM public.device_last_services s
                WHERE s.org_id = v.org_id AND s.device_id = v.old_device_id
                  AND s.address_space_id = v.address_space_id AND s.family = v.family
                  AND s.ip = ANY(v.open_old_ips)
            )) AS has_old_services
        FROM valid v, unnest(v.open_old_ips) AS u(ip)
        GROUP BY 1, 2, 3, 4
    ),
    updated AS (
        UPDATE public.device_last_scans ln
        SET settled_ips = ARRAY(SELECT DISTINCT ip FROM unnest(ln.settled_ips || g.all_open_old_ips) AS u(ip) ORDER BY ip),
            scanned_at = greatest(ln.scanned_at, g.max_old_scanned_at),
            empty = ln.empty AND NOT g.has_old_services
        FROM grouped g
        WHERE ln.org_id = g.org_id AND ln.device_id = g.new_device_id
          AND ln.address_space_id = g.address_space_id AND ln.family = g.family
        RETURNING ln.org_id, ln.device_id
    )
    INSERT INTO public.device_last_services (org_id, device_id, address_space_id, family, ip, transport, port,
        protocol, product, version, cpes, os, data, signs, signs_whole, worker_id, first_seen, since, last_seen)
    SELECT s.org_id, v.new_device_id, s.address_space_id, s.family, s.ip, s.transport, s.port,
        s.protocol, s.product, s.version, s.cpes, s.os, s.data, s.signs, s.signs_whole, s.worker_id, s.first_seen, s.since, s.last_seen
    FROM valid v
    JOIN public.device_last_services s ON s.org_id = v.org_id AND s.device_id = v.old_device_id
        AND s.address_space_id = v.address_space_id AND s.family = v.family
        AND s.ip = ANY(v.open_old_ips)
    ON CONFLICT (org_id, device_id, address_space_id, family, ip, transport, port) DO NOTHING;
    RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER last_scans_merge_open_nics AFTER INSERT ON device_aliases
    REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT
    EXECUTE FUNCTION last_scans_merge_open_nics();

-- +goose Down
SET LOCAL lock_timeout = '3s';
DROP TRIGGER last_scans_merge_open_nics ON device_aliases;
DROP FUNCTION last_scans_merge_open_nics();
DELETE FROM device_stores WHERE table_name IN ('device_last_scans', 'device_last_services');
DROP VIEW device_last_services_now;
DROP VIEW device_last_scans_now;
DROP TABLE device_last_services;
DROP TABLE device_last_scans;
