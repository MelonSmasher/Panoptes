-- +goose Up
-- These are for each statement and not for each row, so that they lock the queue in the order of the devices, whatever order the computers come in.
-- The version before never calls the two functions by itself: only these triggers do, and those below do the same for it.
DROP TRIGGER classify_computer_deleted ON directory_computers;
DROP TRIGGER classify_computer_changed ON directory_computers;
DROP TRIGGER classify_computer_ended ON directory_computer_places;
DROP TRIGGER classify_computer_placed ON directory_computer_places;
DROP FUNCTION classify_computer_changed();
DROP FUNCTION classify_computer_placed();
-- +goose StatementBegin
CREATE FUNCTION classify_places_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    orgs  text[];
    macs  macaddr[];
    v_org text;
BEGIN
    IF TG_OP = 'INSERT' THEN
        SELECT array_agg(n.org_id), array_agg(n.mac) INTO orgs, macs FROM new_rows n;
    ELSIF TG_OP = 'DELETE' THEN
        SELECT array_agg(o.org_id), array_agg(o.mac) INTO orgs, macs FROM old_rows o;
    ELSE
        -- It's written down again every few hours that a computer is still there, and that's nothing new.
        SELECT array_agg(n.org_id), array_agg(n.mac) INTO orgs, macs
            FROM new_rows n JOIN old_rows o USING (org_id, object_id, mac) WHERE o.ended_at IS DISTINCT FROM n.ended_at;
    END IF;
    FOR v_org IN SELECT DISTINCT c.org_id FROM unnest(orgs) AS c (org_id) ORDER BY 1 LOOP
        PERFORM public.classify_again(v_org, ARRAY(SELECT m.device_id FROM unnest(orgs, macs) AS c (org_id, mac)
            JOIN public.device_macs m ON m.org_id = c.org_id AND m.mac = c.mac WHERE c.org_id = v_org));
    END LOOP;
    RETURN NULL;
END
$$;
CREATE FUNCTION classify_computers_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    orgs    text[];
    objects text[];
    v_org   text;
BEGIN
    IF TG_OP = 'DELETE' THEN
        SELECT array_agg(o.org_id), array_agg(o.object_id) INTO orgs, objects FROM old_rows o;
    ELSE
        SELECT array_agg(n.org_id), array_agg(n.object_id) INTO orgs, objects FROM new_rows n JOIN old_rows o USING (org_id, source_id, object_id)
            WHERE (o.os, o.os_version, o.dns_host_name, o.disabled, o.gone_at) IS DISTINCT FROM (n.os, n.os_version, n.dns_host_name, n.disabled, n.gone_at);
    END IF;
    FOR v_org IN SELECT DISTINCT c.org_id FROM unnest(orgs) AS c (org_id) ORDER BY 1 LOOP
        PERFORM public.classify_again(v_org, ARRAY(SELECT m.device_id FROM unnest(orgs, objects) AS c (org_id, object_id)
            JOIN public.directory_computer_places p ON p.org_id = c.org_id AND p.object_id = c.object_id AND p.ended_at IS NULL
            JOIN public.device_macs m ON m.org_id = p.org_id AND m.mac = p.mac WHERE c.org_id = v_org));
    END LOOP;
    RETURN NULL;
END
$$;
-- A directory that's turned off says nothing any more, and nobody reads there who is disabled by now.
CREATE FUNCTION classify_directory_switched() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM public.classify_again(NEW.org_id, ARRAY(SELECT m.device_id FROM public.directory_computers c
        JOIN public.directory_computer_places p ON p.org_id = c.org_id AND p.object_id = c.object_id AND p.ended_at IS NULL
        JOIN public.device_macs m ON m.org_id = p.org_id AND m.mac = p.mac WHERE c.org_id = NEW.org_id AND c.source_id = NEW.source_id));
    RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER classify_places_added AFTER INSERT ON directory_computer_places REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION classify_places_changed();
CREATE TRIGGER classify_places_changed AFTER UPDATE ON directory_computer_places REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION classify_places_changed();
CREATE TRIGGER classify_places_removed AFTER DELETE ON directory_computer_places REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION classify_places_changed();
CREATE TRIGGER classify_computers_changed AFTER UPDATE ON directory_computers REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION classify_computers_changed();
CREATE TRIGGER classify_computers_removed AFTER DELETE ON directory_computers REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION classify_computers_changed();
CREATE TRIGGER classify_directory_switched AFTER UPDATE ON directory_computer_sources FOR EACH ROW
    WHEN (OLD.enabled IS DISTINCT FROM NEW.enabled) EXECUTE FUNCTION classify_directory_switched();

-- Two versions of Windows that can be one and the same: "10 1607 or Server 2016" and "Server 2016 Standard". Then somebody has only found out more.
-- +goose StatementBegin
CREATE FUNCTION same_windows(a text, b text) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT AS $$
    SELECT EXISTS (SELECT 1 FROM unnest(string_to_array(a, ' or ')) AS x (v), unnest(string_to_array(b, ' or ')) AS y (v)
        WHERE x.v = y.v OR starts_with(x.v, 'Server ') AND ( -- with its edition or without, but R2 is another release
            starts_with(x.v, y.v || ' ') AND NOT starts_with(x.v, y.v || ' R2') OR starts_with(y.v, x.v || ' ') AND NOT starts_with(y.v, x.v || ' R2')))
$$;
-- Starts from: function:vuln_system_changed 9e35ef7578e5
CREATE OR REPLACE FUNCTION vuln_system_changed() RETURNS trigger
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
            AND coalesce(current_setting('panoptes.correction', true), '') <> 'on'
            AND NOT (NEW.value = 'windows' AND public.same_windows(OLD.version, NEW.version));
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
-- +goose StatementEnd
GRANT EXECUTE ON FUNCTION same_windows(text, text) TO panoptes_app;

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION vuln_system_changed() RETURNS trigger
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
-- +goose StatementEnd
DROP FUNCTION same_windows(text, text);
DROP TRIGGER classify_directory_switched ON directory_computer_sources;
DROP TRIGGER classify_computers_removed ON directory_computers;
DROP TRIGGER classify_computers_changed ON directory_computers;
DROP TRIGGER classify_places_removed ON directory_computer_places;
DROP TRIGGER classify_places_changed ON directory_computer_places;
DROP TRIGGER classify_places_added ON directory_computer_places;
DROP FUNCTION classify_directory_switched();
DROP FUNCTION classify_computers_changed();
DROP FUNCTION classify_places_changed();
-- +goose StatementBegin
CREATE FUNCTION classify_computer_placed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM public.classify_again(coalesce(NEW.org_id, OLD.org_id), ARRAY(SELECT m.device_id FROM public.device_macs m
        WHERE m.org_id = coalesce(NEW.org_id, OLD.org_id) AND m.mac = coalesce(NEW.mac, OLD.mac)));
    RETURN NULL;
END
$$;
CREATE FUNCTION classify_computer_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM public.classify_again(OLD.org_id, ARRAY(SELECT m.device_id FROM public.directory_computer_places p JOIN public.device_macs m ON m.org_id = p.org_id AND m.mac = p.mac
        WHERE p.org_id = OLD.org_id AND p.object_id = OLD.object_id AND p.ended_at IS NULL));
    RETURN NULL;
END
$$;
-- +goose StatementEnd
-- It's written down again every few hours that a computer is still there, and that's nothing new.
CREATE TRIGGER classify_computer_placed AFTER INSERT OR DELETE ON directory_computer_places FOR EACH ROW EXECUTE FUNCTION classify_computer_placed();
CREATE TRIGGER classify_computer_ended AFTER UPDATE ON directory_computer_places FOR EACH ROW
    WHEN (OLD.ended_at IS DISTINCT FROM NEW.ended_at) EXECUTE FUNCTION classify_computer_placed();
CREATE TRIGGER classify_computer_changed AFTER UPDATE ON directory_computers FOR EACH ROW
    WHEN ((OLD.os, OLD.os_version, OLD.dns_host_name, OLD.disabled, OLD.gone_at) IS DISTINCT FROM (NEW.os, NEW.os_version, NEW.dns_host_name, NEW.disabled, NEW.gone_at))
    EXECUTE FUNCTION classify_computer_changed();
CREATE TRIGGER classify_computer_deleted AFTER DELETE ON directory_computers FOR EACH ROW EXECUTE FUNCTION classify_computer_changed();
