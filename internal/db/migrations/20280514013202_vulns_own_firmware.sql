-- Printers, cameras and the like say which firmware they have, and nothing about a system. Which holes that has depends on who
-- made the device and on the model.
--
-- Starts from: function:vuln_device_came_or_went 98095660a79a

-- +goose Up
SET LOCAL lock_timeout = '3s';

-- As vuln_system_changed does for systems: another firmware is news, and one that's known for the first time isn't. Neither is
-- what else is found out about the device. Without a firmware, nothing is compared by any of it.
-- +goose StatementBegin
CREATE FUNCTION vuln_firmware_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    was     text;
    runs    text;
    changed text;
    news    boolean;
    org     text;
    id      text;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        was := CASE WHEN OLD.value <> '' THEN OLD.value || CASE WHEN OLD.probably THEN ' ?' ELSE '' END END;
        org := OLD.org_id;
        id := OLD.device_id;
        changed := OLD.fact;
    END IF;
    IF TG_OP <> 'DELETE' THEN
        runs := CASE WHEN NEW.value <> '' THEN NEW.value || CASE WHEN NEW.probably THEN ' ?' ELSE '' END END;
        org := NEW.org_id;
        id := NEW.device_id;
        changed := NEW.fact;
    END IF;
    IF was IS NOT DISTINCT FROM runs OR changed <> 'firmware' AND NOT EXISTS (
        SELECT 1 FROM public.device_facts f WHERE f.org_id = org AND f.device_id = id AND f.fact = 'firmware') THEN
        RETURN NULL;
    END IF;
    news := changed = 'firmware' AND was IS NOT NULL AND runs IS NOT NULL AND right(was, 2) <> ' ?' AND right(runs, 2) <> ' ?'
        AND coalesce(current_setting('panoptes.correction', true), '') <> 'on';
    IF news THEN
        INSERT INTO public.vuln_news (org_id, device_id, what) VALUES (org, id, 'system')
        ON CONFLICT (org_id, device_id, what) DO UPDATE SET stamp = EXCLUDED.stamp;
    END IF;
    INSERT INTO public.vuln_queue AS q (org_id, device_id, rematch, baseline) VALUES (org, id, true, NOT news)
    ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, baseline = q.baseline OR EXCLUDED.baseline, stamp = EXCLUDED.stamp;
    RETURN NULL;
END
$$;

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
            OR EXISTS (SELECT 1 FROM public.device_facts f WHERE f.org_id = NEW.org_id AND f.device_id = NEW.device_id AND NOT f.probably AND (f.fact = 'os' AND f.version <> '' OR f.fact = 'firmware' AND f.value <> ''))
    ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, baseline = true, stamp = EXCLUDED.stamp;
    RETURN NULL;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER vuln_firmware_known AFTER INSERT ON device_facts FOR EACH ROW
    WHEN (NEW.fact IN ('maker', 'model', 'firmware')) EXECUTE FUNCTION vuln_firmware_changed();
CREATE TRIGGER vuln_firmware_changed AFTER UPDATE OF value, probably ON device_facts FOR EACH ROW
    WHEN (NEW.fact IN ('maker', 'model', 'firmware')) EXECUTE FUNCTION vuln_firmware_changed();
CREATE TRIGGER vuln_firmware_gone AFTER DELETE ON device_facts FOR EACH ROW
    WHEN (OLD.fact IN ('maker', 'model', 'firmware')) EXECUTE FUNCTION vuln_firmware_changed();

-- As for the system: nobody has queued what's known already.
INSERT INTO vuln_queue AS q (org_id, device_id, rematch, baseline)
    SELECT org_id, device_id, true, true FROM device_facts WHERE fact = 'firmware' AND value <> '' AND NOT probably ORDER BY 1, 2
ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, baseline = true, stamp = EXCLUDED.stamp;

-- +goose Down
SET LOCAL lock_timeout = '3s';
DROP TRIGGER vuln_firmware_gone ON device_facts;
DROP TRIGGER vuln_firmware_changed ON device_facts;
DROP TRIGGER vuln_firmware_known ON device_facts;
DROP FUNCTION vuln_firmware_changed();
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
            OR EXISTS (SELECT 1 FROM public.device_facts f WHERE f.org_id = NEW.org_id AND f.device_id = NEW.device_id AND f.fact = 'os' AND f.version <> '' AND NOT f.probably)
    ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, baseline = true, stamp = EXCLUDED.stamp;
    RETURN NULL;
END
$$;
-- +goose StatementEnd
