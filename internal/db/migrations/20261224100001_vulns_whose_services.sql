-- +goose Up

-- Whose the services are that were found at an address, by the generation that they were found in. They're a
-- device's while it has the address, unless several hosts seem to use it. Once a device is gone altogether,
-- those that it had are still its own. In between they're nobody's: it's on the network, but not there any more.
-- Whoever asks which services a device has asks this.
CREATE VIEW service_holders WITH (security_invoker = true) AS
    SELECT b.org_id, b.address_space_id, b.ip, b.generation, b.device_id, b.closed_at
    FROM bindings b JOIN devices d USING (org_id, device_id)
    WHERE b.closed_at IS NULL AND NOT b.contested AND d.status IN ('active', 'stale') OR b.closed_at IS NOT NULL AND d.status = 'stale';
GRANT SELECT ON service_holders TO panoptes_app;

-- What's news about a device in vuln_queue: a CVE's ID, or a service as vuln_place has it. A device can be in the
-- queue for something else as well that concerns many, such as new rules. People hear at once of what's in
-- here, and the rest goes into a digest.
CREATE TABLE vuln_news (
    org_id    text   NOT NULL,
    device_id text   NOT NULL,
    what      text   NOT NULL,
    -- Another one each time, as in vuln_queue.
    stamp     bigint NOT NULL DEFAULT nextval('vuln_queue_stamp'),
    PRIMARY KEY (org_id, device_id, what)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON vuln_news TO panoptes_app;

-- +goose StatementBegin
CREATE FUNCTION vuln_place(s active_services) RETURNS text
LANGUAGE sql STABLE
AS $$ SELECT concat_ws(' ', s.address_space_id, host(s.ip), s.transport, s.port) $$;

-- What a banner says about who has built the software. Everything else that matters for comparing it is in
-- other columns. Package match looks for these, too.
CREATE FUNCTION vuln_maker(s active_services) RETURNS text
LANGUAGE sql STABLE
AS $$
    SELECT CASE WHEN s.cpes::text ~ ':(http_server|mariadb):' THEN lower(substring(s.data FROM '(?i)apache/\S+ \(unix\)|-mariadb-[a-z0-9:.+~-]*')) END
$$;

-- The device that a service belongs to, or NULL if it's nobody's.
CREATE OR REPLACE FUNCTION vuln_owner(s active_services) RETURNS text
LANGUAGE sql STABLE
AS $$
    SELECT h.device_id FROM service_holders h
    WHERE h.org_id = s.org_id AND h.address_space_id = s.address_space_id AND h.ip = s.ip AND h.generation = s.generation
    ORDER BY h.closed_at DESC NULLS FIRST, h.device_id LIMIT 1
$$;

CREATE OR REPLACE FUNCTION vuln_service_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    old_owner text;
    new_owner text;
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.cpes = OLD.cpes AND NEW.os = OLD.os AND NEW.generation = OLD.generation
        AND (NEW.data = OLD.data OR vuln_maker(NEW) IS NOT DISTINCT FROM vuln_maker(OLD)) THEN
        RETURN NULL;
    END IF;
    IF TG_OP <> 'INSERT' THEN
        old_owner := vuln_owner(OLD);
    END IF;
    IF TG_OP <> 'DELETE' THEN
        new_owner := vuln_owner(NEW);
    END IF;
    IF new_owner IS NOT NULL THEN
        INSERT INTO vuln_news (org_id, device_id, what) VALUES (NEW.org_id, new_owner, vuln_place(NEW))
        ON CONFLICT (org_id, device_id, what) DO UPDATE SET stamp = EXCLUDED.stamp;
    END IF;
    INSERT INTO vuln_queue (org_id, device_id, rematch, baseline)
        SELECT DISTINCT coalesce(NEW.org_id, OLD.org_id), o.id, true, false FROM unnest(ARRAY[old_owner, new_owner]) AS o (id) WHERE o.id IS NOT NULL ORDER BY 2
    ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, stamp = EXCLUDED.stamp;
    RETURN NULL;
END
$$;

-- An address counts for a device now, or doesn't any more. Nothing new has been found there, so whatever comes
-- of it is no news.
CREATE FUNCTION vuln_binding_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    INSERT INTO vuln_queue (org_id, device_id, rematch, baseline)
        SELECT DISTINCT b.org_id, b.device_id, true, true
        FROM (VALUES (OLD.org_id, OLD.device_id, OLD.address_space_id, OLD.ip, OLD.generation),
            (NEW.org_id, NEW.device_id, NEW.address_space_id, NEW.ip, NEW.generation)) AS b (org_id, device_id, address_space_id, ip, generation)
        WHERE b.device_id IS NOT NULL AND EXISTS (SELECT 1 FROM active_services s
            WHERE s.org_id = b.org_id AND s.address_space_id = b.address_space_id AND s.ip = b.ip AND s.generation = b.generation)
        ORDER BY 2
    ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, baseline = true, stamp = EXCLUDED.stamp;
    RETURN NULL;
END
$$;

-- The addresses that a device had count while it's gone.
CREATE FUNCTION vuln_device_came_or_went() RETURNS trigger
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
GRANT EXECUTE ON FUNCTION vuln_place(active_services), vuln_maker(active_services) TO panoptes_app;

-- These rows change all the time, and nearly never in this.
CREATE TRIGGER vuln_binding_changed AFTER UPDATE ON bindings FOR EACH ROW
    WHEN ((OLD.closed_at IS NULL) <> (NEW.closed_at IS NULL) OR OLD.contested <> NEW.contested OR OLD.generation <> NEW.generation
        OR OLD.device_id IS DISTINCT FROM NEW.device_id)
    EXECUTE FUNCTION vuln_binding_changed();
CREATE TRIGGER vuln_binding_gone AFTER DELETE ON bindings FOR EACH ROW EXECUTE FUNCTION vuln_binding_changed();
CREATE TRIGGER vuln_device_came_or_went AFTER UPDATE OF status ON devices FOR EACH ROW
    WHEN (OLD.status <> NEW.status AND NEW.status IN ('active', 'stale'))
    EXECUTE FUNCTION vuln_device_came_or_went();

-- Until now, the services at addresses that a device has given up have counted for it.
INSERT INTO vuln_queue AS q (org_id, device_id, rematch, baseline)
    SELECT DISTINCT p.org_id, p.device_id, true, true FROM vuln_device_products p JOIN devices d USING (org_id, device_id) WHERE d.status IN ('active', 'stale')
ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, stamp = EXCLUDED.stamp;

-- +goose Down
DROP TRIGGER vuln_device_came_or_went ON devices;
DROP TRIGGER vuln_binding_gone ON bindings;
DROP TRIGGER vuln_binding_changed ON bindings;
DROP FUNCTION vuln_device_came_or_went();
DROP FUNCTION vuln_binding_changed();
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION vuln_owner(s active_services) RETURNS text
LANGUAGE sql STABLE
AS $$
    SELECT coalesce(a.new_device_id, o.id) FROM (SELECT coalesce((
        SELECT b.device_id FROM bindings b
        WHERE b.org_id = s.org_id AND b.address_space_id = s.address_space_id AND b.ip = s.ip AND b.generation = s.generation), s.device_id) AS id) o
    LEFT JOIN device_aliases a ON a.org_id = s.org_id AND a.old_device_id = o.id
$$;

CREATE OR REPLACE FUNCTION vuln_service_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    owners text[] := '{}';
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.cpes = OLD.cpes AND NEW.os = OLD.os AND NEW.device_id = OLD.device_id AND NEW.generation = OLD.generation THEN
        RETURN NULL;
    END IF;
    IF TG_OP <> 'INSERT' THEN
        owners := owners || vuln_owner(OLD);
    END IF;
    IF TG_OP <> 'DELETE' THEN
        owners := owners || vuln_owner(NEW);
    END IF;
    INSERT INTO vuln_queue (org_id, device_id, rematch, baseline)
        SELECT DISTINCT coalesce(NEW.org_id, OLD.org_id), o.id, true, false FROM unnest(owners) AS o (id) ORDER BY 2
    ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, stamp = EXCLUDED.stamp;
    RETURN NULL;
END
$$;
-- +goose StatementEnd
DROP FUNCTION vuln_maker(active_services);
DROP FUNCTION vuln_place(active_services);
DROP TABLE vuln_news;
DROP VIEW service_holders;
