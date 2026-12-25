-- +goose Up

-- What the index shows of a device has changed: a score, a suppression, or whether a CVE is exploited.
-- Comparing its services again may well find that nothing has changed, and then only this says that the
-- index has to hear of it.
ALTER TABLE vuln_queue ADD COLUMN reindex boolean NOT NULL DEFAULT false;
UPDATE vuln_queue SET reindex = true WHERE NOT rematch;

-- The device that a service belongs to: whoever has its address under its generation, or else whose it
-- was. If that one has been merged into another, it's the other.
-- +goose StatementBegin
CREATE FUNCTION vuln_owner(s active_services) RETURNS text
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
GRANT EXECUTE ON FUNCTION vuln_owner(active_services) TO panoptes_app;

-- Until when the data of a load is complete: the NVD's time when it started, or ours if that's earlier.
-- NULL: nothing has been fetched yet.
ALTER TABLE vuln_nvd_load ADD COLUMN complete_to timestamptz;

-- The records that nobody here can read. An older form of them may still be there. For a load, those
-- that it has come across.
ALTER TABLE vuln_sources ADD COLUMN unread text[] NOT NULL DEFAULT '{}';
ALTER TABLE vuln_nvd_load ADD COLUMN unread text[] NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE vuln_nvd_load DROP COLUMN unread;
ALTER TABLE vuln_sources DROP COLUMN unread;
ALTER TABLE vuln_nvd_load DROP COLUMN complete_to;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION vuln_service_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.cpes = OLD.cpes AND NEW.os = OLD.os AND NEW.device_id = OLD.device_id AND NEW.generation = OLD.generation THEN
        RETURN NULL;
    END IF;
    IF TG_OP <> 'INSERT' THEN
        INSERT INTO vuln_queue (org_id, device_id, rematch, baseline) VALUES (OLD.org_id, OLD.device_id, true, false)
        ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, stamp = EXCLUDED.stamp;
    END IF;
    IF TG_OP = 'INSERT' OR TG_OP = 'UPDATE' AND NEW.device_id <> OLD.device_id THEN
        INSERT INTO vuln_queue (org_id, device_id, rematch, baseline) VALUES (NEW.org_id, NEW.device_id, true, false)
        ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, stamp = EXCLUDED.stamp;
    END IF;
    RETURN NULL;
END
$$;
-- +goose StatementEnd
DROP FUNCTION vuln_owner(active_services);
ALTER TABLE vuln_queue DROP COLUMN reindex;
