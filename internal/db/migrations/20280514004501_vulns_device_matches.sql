-- Device-level vulnerability matches (starting with last-known scanned services), plus the views
-- live_service_holders and active_device_vulns so every reader uses device_last_scans_now.in_use
-- to decide between active_services and the last-known snapshot for each (space, family).
--
-- Starts from: function:vuln_device_came_or_went 22dcbde357ba
-- Starts from: trigger:devices.vuln_device_came_or_went 7cd7795bdb8c

-- +goose Up
SET LOCAL lock_timeout = '3s';

CREATE TABLE vuln_device_matches (
    org_id           text        NOT NULL,
    device_id        text        NOT NULL,
    -- For kind = 'last_service': "<address_space_id> <ip> <transport> <port>".
    subject_key      text        NOT NULL,
    cve_id           text        NOT NULL REFERENCES vuln_cves,
    kind             text        NOT NULL CHECK (kind IN ('last_service')),
    -- Empty for device-wide matches; non-empty for last_service.
    address_space_id text        NOT NULL DEFAULT '',
    ip               inet,
    transport        text        NOT NULL DEFAULT '' CHECK (transport IN ('', 'tcp', 'udp')),
    port             integer     NOT NULL DEFAULT 0 CHECK (port BETWEEN 0 AND 65535),
    product          text        NOT NULL DEFAULT '',
    version          text        NOT NULL DEFAULT '',
    evidence         text        NOT NULL DEFAULT '',
    source_clue      text        NOT NULL DEFAULT '' CHECK (source_clue IN ('', 'scan')),
    confidence       text        NOT NULL CHECK (confidence IN ('likely', 'possible')),
    caveats          text[]      NOT NULL,
    platform         text        NOT NULL CHECK (platform IN ('', 'confirmed', 'unconfirmed')),
    cpe              text        NOT NULL,
    criterion        jsonb       NOT NULL,
    first_matched_at timestamptz NOT NULL,
    source           text        NOT NULL DEFAULT 'nvd' CHECK (source IN ('nvd', 'vendor', 'both')),
    PRIMARY KEY (org_id, device_id, subject_key, cve_id),
    FOREIGN KEY (org_id, device_id) REFERENCES devices ON DELETE CASCADE,
    CHECK (CASE confidence WHEN 'likely' THEN caveats <@ '{every_version,unrepaired}' ELSE caveats <> '{}' END)
);
CREATE INDEX vuln_device_matches_cve ON vuln_device_matches (cve_id);
CREATE INDEX vuln_device_matches_device_cve ON vuln_device_matches (org_id, device_id, cve_id);
GRANT SELECT, INSERT, UPDATE, DELETE ON vuln_device_matches TO panoptes_app;

-- live_service_holders is service_holders excluding any (device, address_space, family) where
-- device_last_scans_now.in_use is true (so the snapshot counts instead).
CREATE VIEW live_service_holders WITH (security_invoker = true) AS
    SELECT h.org_id, h.address_space_id, h.ip, h.generation, h.device_id, h.closed_at
    FROM service_holders h
    WHERE NOT EXISTS (
        SELECT 1 FROM device_last_scans_now l
        WHERE l.org_id = h.org_id
          AND l.device_id = h.device_id
          AND l.address_space_id = h.address_space_id
          AND l.family = family(h.ip)
          AND l.in_use
    );
GRANT SELECT ON live_service_holders TO panoptes_app;

-- active_device_vulns filters vuln_device_matches so last_service rows count only while
-- device_last_scans_now.in_use is true for their (device, address_space, family).
CREATE VIEW active_device_vulns WITH (security_invoker = true) AS
    SELECT m.*
    FROM vuln_device_matches m
    WHERE m.kind <> 'last_service'
       OR EXISTS (
           SELECT 1 FROM device_last_scans_now l
           WHERE l.org_id = m.org_id
             AND l.device_id = m.device_id
             AND l.address_space_id = m.address_space_id
             AND l.family = family(m.ip)
             AND l.in_use
       );
GRANT SELECT ON active_device_vulns TO panoptes_app;

-- Whoever changes what a device was last known to run needn't know about vulnerabilities. None of it is news: what a
-- scan has found is in vuln_news already. These are for each statement and not for each row, so that they lock the queue
-- in the order that package catalog does.
-- +goose StatementBegin
CREATE FUNCTION vuln_last_scan_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    orgs    text[];
    devices text[];
BEGIN
    IF TG_OP = 'DELETE' THEN
        SELECT array_agg(org_id), array_agg(device_id) INTO orgs, devices FROM old_rows;
    ELSE
        SELECT array_agg(org_id), array_agg(device_id) INTO orgs, devices FROM new_rows;
    END IF;
    IF orgs IS NOT NULL THEN
        INSERT INTO public.vuln_queue (org_id, device_id, rematch, baseline)
            SELECT DISTINCT c.org_id, coalesce((SELECT a.new_device_id FROM public.device_aliases a WHERE a.org_id = c.org_id AND a.old_device_id = c.device_id), c.device_id), true, true
            FROM unnest(orgs, devices) AS c (org_id, device_id) ORDER BY 1, 2
        ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, stamp = EXCLUDED.stamp;
    END IF;
    RETURN NULL;
END
$$;

-- A device has got one of the addresses that it was last scanned at, or has lost it. Bindings change all the time, and
-- nearly never in this: EXCEPT finds the few that have in one go, whatever Postgres knows about how many there are.
CREATE FUNCTION vuln_last_address_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    orgs    text[];
    devices text[];
    spaces  text[];
    ips     inet[];
BEGIN
    IF TG_OP = 'INSERT' THEN
        SELECT array_agg(org_id), array_agg(device_id), array_agg(address_space_id), array_agg(ip) INTO orgs, devices, spaces, ips
            FROM new_rows WHERE device_id IS NOT NULL;
    ELSIF TG_OP = 'DELETE' THEN
        SELECT array_agg(org_id), array_agg(device_id), array_agg(address_space_id), array_agg(ip) INTO orgs, devices, spaces, ips
            FROM old_rows WHERE device_id IS NOT NULL;
    ELSE
        SELECT array_agg(org_id), array_agg(device_id), array_agg(address_space_id), array_agg(ip) INTO orgs, devices, spaces, ips FROM (
            (SELECT org_id, device_id, address_space_id, ip, closed_at IS NULL AS open, contested, opened_at FROM old_rows
                EXCEPT SELECT org_id, device_id, address_space_id, ip, closed_at IS NULL, contested, opened_at FROM new_rows)
            UNION ALL
            (SELECT org_id, device_id, address_space_id, ip, closed_at IS NULL, contested, opened_at FROM new_rows
                EXCEPT SELECT org_id, device_id, address_space_id, ip, closed_at IS NULL, contested, opened_at FROM old_rows)
        ) c WHERE device_id IS NOT NULL;
    END IF;
    IF orgs IS NOT NULL THEN
        INSERT INTO public.vuln_queue (org_id, device_id, rematch, baseline)
            SELECT DISTINCT c.org_id, c.now, true, true
            FROM (SELECT x.*, coalesce((SELECT a.new_device_id FROM public.device_aliases a WHERE a.org_id = x.org_id AND a.old_device_id = x.device_id), x.device_id) AS now
                FROM unnest(orgs, devices, spaces, ips) AS x (org_id, device_id, address_space_id, ip)) c
            CROSS JOIN LATERAL (
                SELECT FROM (SELECT c.now AS part_id UNION ALL SELECT a.old_device_id FROM public.device_aliases a WHERE a.org_id = c.org_id AND a.new_device_id = c.now) o
                JOIN public.device_last_scans l ON l.org_id = c.org_id AND l.device_id = o.part_id AND l.address_space_id = c.address_space_id AND l.family = family(c.ip)
                WHERE c.ip = ANY (l.settled_ips) OR NOT l.complete OR cardinality(l.settled_ips) = 0
                LIMIT 1
            ) l
            ORDER BY 1, 2
        ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, stamp = EXCLUDED.stamp;
    END IF;
    RETURN NULL;
END
$$;

-- The addresses and last-known snapshots of a device change when it becomes active, stale or retired.
CREATE OR REPLACE FUNCTION vuln_device_came_or_went() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    INSERT INTO public.vuln_queue (org_id, device_id, rematch, baseline)
        SELECT NEW.org_id, NEW.device_id, true, true
        WHERE EXISTS (SELECT 1 FROM public.bindings b JOIN public.active_services s USING (org_id, address_space_id, ip, generation)
                WHERE b.org_id = NEW.org_id AND b.device_id = NEW.device_id AND b.closed_at IS NOT NULL)
            OR EXISTS (SELECT 1 FROM public.device_last_scans l WHERE l.org_id = NEW.org_id AND l.device_id = NEW.device_id)
            OR EXISTS (SELECT 1 FROM public.vuln_device_matches m WHERE m.org_id = NEW.org_id AND m.device_id = NEW.device_id)
            OR EXISTS (SELECT 1 FROM public.vuln_device_products p WHERE p.org_id = NEW.org_id AND p.device_id = NEW.device_id)
    ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, baseline = true, stamp = EXCLUDED.stamp;
    RETURN NULL;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER vuln_last_scan_added AFTER INSERT ON device_last_scans REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION vuln_last_scan_changed();
CREATE TRIGGER vuln_last_scan_changed AFTER UPDATE ON device_last_scans REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION vuln_last_scan_changed();
CREATE TRIGGER vuln_last_scan_gone AFTER DELETE ON device_last_scans REFERENCING OLD TABLE AS old_rows
    FOR EACH STATEMENT EXECUTE FUNCTION vuln_last_scan_changed();

CREATE TRIGGER vuln_last_address_added AFTER INSERT ON bindings REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION vuln_last_address_changed();
CREATE TRIGGER vuln_last_address_changed AFTER UPDATE ON bindings REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION vuln_last_address_changed();
CREATE TRIGGER vuln_last_address_gone AFTER DELETE ON bindings REFERENCING OLD TABLE AS old_rows
    FOR EACH STATEMENT EXECUTE FUNCTION vuln_last_address_changed();

DROP TRIGGER vuln_device_came_or_went ON devices;
CREATE TRIGGER vuln_device_came_or_went AFTER UPDATE OF status ON devices FOR EACH ROW
    WHEN (OLD.status <> NEW.status AND NEW.status IN ('active', 'stale', 'retired'))
    EXECUTE FUNCTION vuln_device_came_or_went();

-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
            ('vuln_device_matches', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$)
        ON CONFLICT DO NOTHING;
    END IF;
END $do$;
-- +goose StatementEnd

-- Queue every active/stale device backfilled into device_last_scans so stale devices keep their
-- vulnerabilities immediately after upgrade and active snapshots stay warm (baseline = true: no alerts).
INSERT INTO vuln_queue (org_id, device_id, rematch, baseline)
SELECT DISTINCT l.org_id,
    coalesce((SELECT a.new_device_id FROM device_aliases a WHERE a.org_id = l.org_id AND a.old_device_id = l.device_id), l.device_id),
    true, true
FROM device_last_scans l
JOIN devices d ON d.org_id = l.org_id
  AND d.device_id = coalesce((SELECT a.new_device_id FROM device_aliases a WHERE a.org_id = l.org_id AND a.old_device_id = l.device_id), l.device_id)
  AND d.status IN ('active', 'stale')
ORDER BY 1, 2
ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, stamp = EXCLUDED.stamp;

-- +goose Down
SET LOCAL lock_timeout = '3s';
DELETE FROM device_stores WHERE table_name = 'vuln_device_matches';
DROP TRIGGER vuln_device_came_or_went ON devices;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION vuln_device_came_or_went() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    INSERT INTO vuln_queue (org_id, device_id, rematch, baseline)
        SELECT NEW.org_id, NEW.device_id, true, true
        WHERE EXISTS (SELECT 1 FROM bindings b JOIN active_services s USING (org_id, address_space_id, ip, generation)
            WHERE b.org_id = NEW.org_id AND b.device_id = NEW.device_id AND b.closed_at IS NOT NULL)
    ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, baseline = true, stamp = EXCLUDED.stamp;
    RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER vuln_device_came_or_went AFTER UPDATE OF status ON devices FOR EACH ROW
    WHEN (OLD.status <> NEW.status AND NEW.status IN ('active', 'stale'))
    EXECUTE FUNCTION vuln_device_came_or_went();
DROP TRIGGER vuln_last_address_gone ON bindings;
DROP TRIGGER vuln_last_address_changed ON bindings;
DROP TRIGGER vuln_last_address_added ON bindings;
DROP TRIGGER vuln_last_scan_gone ON device_last_scans;
DROP TRIGGER vuln_last_scan_changed ON device_last_scans;
DROP TRIGGER vuln_last_scan_added ON device_last_scans;
DROP FUNCTION vuln_last_address_changed();
DROP FUNCTION vuln_last_scan_changed();
DROP VIEW active_device_vulns;
DROP VIEW live_service_holders;
DROP TABLE vuln_device_matches;
