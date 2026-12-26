-- What a device runs itself can have vulnerabilities as well, if it says which version that is: EXOS on a switch, which
-- nobody scans. These matches have no address and no port.
--
-- Starts from: function:vuln_device_came_or_went ab6e1a3d4fbe

-- +goose Up
SET LOCAL lock_timeout = '3s';

ALTER TABLE vuln_device_matches DROP CONSTRAINT vuln_device_matches_kind_check, DROP CONSTRAINT vuln_device_matches_source_clue_check,
    ADD CONSTRAINT vuln_device_matches_kind_check CHECK (kind IN ('last_service', 'system')),
    -- For system, it's where that's known from, as device_facts has it.
    ADD CONSTRAINT vuln_device_matches_source_clue_check CHECK (source_clue IN ('', 'scan') OR kind = 'system'),
    ADD CONSTRAINT vuln_device_matches_place CHECK (kind <> 'system' OR address_space_id = '' AND ip IS NULL AND port = 0 AND subject_key = 'system');

-- Whoever finds out what a device runs needn't know about vulnerabilities. Another version of the same system is news: somebody
-- has updated it, or has gone back. That a version is known for the first time isn't, and neither is what panoptes.correction is set
-- for: then only somebody's idea of it has changed.
-- +goose StatementBegin
CREATE FUNCTION vuln_system_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    was  text;
    runs text;
    news boolean := false;
    org  text;
    id   text;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        was := CASE WHEN OLD.version <> '' AND NOT OLD.probably THEN OLD.value || ' ' || OLD.version END;
        org := OLD.org_id;
        id := OLD.device_id;
    END IF;
    IF TG_OP <> 'DELETE' THEN
        runs := CASE WHEN NEW.version <> '' AND NOT NEW.probably THEN NEW.value || ' ' || NEW.version END;
        org := NEW.org_id;
        id := NEW.device_id;
    END IF;
    IF was IS NOT DISTINCT FROM runs THEN
        RETURN NULL;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        news := was IS NOT NULL AND runs IS NOT NULL AND OLD.value = NEW.value
            AND coalesce(current_setting('panoptes.correction', true), '') <> 'on';
    END IF;
    IF news THEN
        INSERT INTO public.vuln_news (org_id, device_id, what) VALUES (org, id, 'system')
        ON CONFLICT (org_id, device_id, what) DO UPDATE SET stamp = EXCLUDED.stamp;
    END IF;
    INSERT INTO public.vuln_queue AS q (org_id, device_id, rematch, baseline) VALUES (org, id, true, NOT news)
    ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, baseline = q.baseline OR EXCLUDED.baseline, stamp = EXCLUDED.stamp;
    RETURN NULL;
END
$$;

-- A device that comes back has its system still, and its matches went when it was retired.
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
            OR EXISTS (SELECT 1 FROM public.device_facts f WHERE f.org_id = NEW.org_id AND f.device_id = NEW.device_id AND f.fact = 'os' AND f.version <> '' AND NOT f.probably)
    ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, baseline = true, stamp = EXCLUDED.stamp;
    RETURN NULL;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER vuln_system_known AFTER INSERT ON device_facts FOR EACH ROW
    WHEN (NEW.fact = 'os') EXECUTE FUNCTION vuln_system_changed();
CREATE TRIGGER vuln_system_changed AFTER UPDATE OF value, version, probably ON device_facts FOR EACH ROW
    WHEN (NEW.fact = 'os') EXECUTE FUNCTION vuln_system_changed();
CREATE TRIGGER vuln_system_gone AFTER DELETE ON device_facts FOR EACH ROW
    WHEN (OLD.fact = 'os') EXECUTE FUNCTION vuln_system_changed();

-- The triggers haven't seen what's known already. The way down has deleted its matches, and the rules may be the same as before.
INSERT INTO vuln_queue AS q (org_id, device_id, rematch, baseline)
    SELECT org_id, device_id, true, true FROM device_facts WHERE fact = 'os' AND version <> '' AND NOT probably ORDER BY 1, 2
ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, baseline = true, stamp = EXCLUDED.stamp;

-- +goose Down
SET LOCAL lock_timeout = '3s';
DROP TRIGGER vuln_system_gone ON device_facts;
DROP TRIGGER vuln_system_changed ON device_facts;
DROP TRIGGER vuln_system_known ON device_facts;
DROP FUNCTION vuln_system_changed();
-- +goose StatementBegin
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
DELETE FROM vuln_device_matches WHERE kind = 'system';
ALTER TABLE vuln_device_matches DROP CONSTRAINT vuln_device_matches_place, DROP CONSTRAINT vuln_device_matches_source_clue_check, DROP CONSTRAINT vuln_device_matches_kind_check,
    ADD CONSTRAINT vuln_device_matches_kind_check CHECK (kind IN ('last_service')),
    ADD CONSTRAINT vuln_device_matches_source_clue_check CHECK (source_clue IN ('', 'scan'));
