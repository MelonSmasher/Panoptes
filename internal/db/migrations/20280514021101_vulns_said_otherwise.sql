-- +goose Up
SET LOCAL lock_timeout = '3s';

-- Once a version is known in another way, such as over SNMP and not by mDNS any more, it can be the same one, written otherwise. So it's
-- compared again, and what comes out of that goes into the digest. It's news if the same source says another one.
-- +goose StatementBegin
CREATE FUNCTION vuln_said_otherwise() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    INSERT INTO public.vuln_queue (org_id, device_id, rematch, baseline) VALUES (NEW.org_id, NEW.device_id, true, true)
    ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, baseline = true, stamp = EXCLUDED.stamp;
    RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER vuln_said_otherwise AFTER UPDATE OF value, version, probably ON device_facts FOR EACH ROW
    WHEN (OLD.clue <> NEW.clue AND (OLD.value, OLD.version, OLD.probably) IS DISTINCT FROM (NEW.value, NEW.version, NEW.probably)
        AND (NEW.fact = 'firmware' OR NEW.fact = 'os' AND (OLD.version <> '' OR NEW.version <> ''))) EXECUTE FUNCTION vuln_said_otherwise();

-- Starts from: trigger:device_facts.vuln_system_changed a7f7b5f07688
DROP TRIGGER vuln_system_changed ON device_facts;
CREATE TRIGGER vuln_system_changed AFTER UPDATE OF value, version, probably ON device_facts FOR EACH ROW
    WHEN (NEW.fact = 'os' AND OLD.clue = NEW.clue) EXECUTE FUNCTION vuln_system_changed();
-- Starts from: trigger:device_facts.vuln_firmware_changed 272b52dcdedd
DROP TRIGGER vuln_firmware_changed ON device_facts;
CREATE TRIGGER vuln_firmware_changed AFTER UPDATE OF value, probably ON device_facts FOR EACH ROW
    WHEN (NEW.fact IN ('maker', 'model') OR NEW.fact = 'firmware' AND OLD.clue = NEW.clue) EXECUTE FUNCTION vuln_firmware_changed();

-- News of the firmware has a name of its own now, because it only counts for what's compared by it.
-- Starts from: function:vuln_firmware_changed 03fe30bae284
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION vuln_firmware_changed() RETURNS trigger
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
        INSERT INTO public.vuln_news (org_id, device_id, what) VALUES (org, id, 'firmware')
        ON CONFLICT (org_id, device_id, what) DO UPDATE SET stamp = EXCLUDED.stamp;
    END IF;
    INSERT INTO public.vuln_queue AS q (org_id, device_id, rematch, baseline) VALUES (org, id, true, NOT news)
    ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, baseline = q.baseline OR EXCLUDED.baseline, stamp = EXCLUDED.stamp;
    RETURN NULL;
END
$$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL lock_timeout = '3s';
DROP TRIGGER vuln_said_otherwise ON device_facts;
DROP FUNCTION vuln_said_otherwise();
DROP TRIGGER vuln_system_changed ON device_facts;
CREATE TRIGGER vuln_system_changed AFTER UPDATE OF value, version, probably ON device_facts FOR EACH ROW WHEN (NEW.fact = 'os') EXECUTE FUNCTION vuln_system_changed();
DROP TRIGGER vuln_firmware_changed ON device_facts;
CREATE TRIGGER vuln_firmware_changed AFTER UPDATE OF value, probably ON device_facts FOR EACH ROW WHEN (NEW.fact IN ('maker', 'model', 'firmware')) EXECUTE FUNCTION vuln_firmware_changed();
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION vuln_firmware_changed() RETURNS trigger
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
-- +goose StatementEnd
UPDATE vuln_news n SET what = 'system' WHERE what = 'firmware' AND NOT EXISTS (SELECT FROM vuln_news o WHERE o.org_id = n.org_id AND o.device_id = n.device_id AND o.what = 'system');
DELETE FROM vuln_news WHERE what = 'firmware';
