-- Starts from: constraint:device_facts.device_facts_fact_check 583713fb8d1b
-- Starts from: function:classify_moved 3f3db8c074bc
-- Starts from: function:classify_neighbor_changed ec499506d9ae
-- Starts from: trigger:locations.classify_moved aeb22ce852c0
-- Starts from: view:device_facts_now 696babe292fc

-- +goose Up

-- What a device tells its switch over LLDP-MED says who made it, its model and its firmware. Its serial number and what
-- its owner calls it are only shown and searched for. Nobody can say another one for a device, as they can its maker.
ALTER TABLE device_facts DROP CONSTRAINT device_facts_fact_check,
    ADD CONSTRAINT device_facts_fact_check CHECK (fact IN ('maker', 'model', 'firmware', 'os', 'virtual', 'serial', 'asset'));
CREATE OR REPLACE VIEW device_facts_now WITH (security_invoker = true) AS
SELECT d.org_id, d.device_id, k.fact, coalesce(c.value, f.value) AS value,
    CASE WHEN c.value IS NULL THEN f.several ELSE '{}' END AS several,
    CASE WHEN c.value IS NULL THEN f.confidence ELSE 1 END AS confidence,
    c.value IS NULL AND f.probably AS probably,
    -- The version is the one of what the rules found, so it only goes with that.
    -- Of virtual, it's how sure the rules are, and a person's word is certain.
    CASE WHEN c.value IS NULL OR c.value = f.value AND k.fact <> 'virtual' THEN f.version ELSE '' END AS version,
    CASE WHEN c.value IS NULL OR c.value = f.value THEN f.built_on ELSE '' END AS built_on,
    CASE WHEN c.value IS NULL OR c.value = f.value THEN f.built_on_version ELSE '' END AS built_on_version,
    CASE WHEN c.value IS NULL THEN f.clue ELSE 'user' END AS clue,
    CASE WHEN c.value IS NULL THEN f.place ELSE '{}' END AS place,
    CASE WHEN c.value IS NULL THEN f.rule ELSE '' END AS rule,
    coalesce(f.reasons, '[]') AS reasons
FROM devices d
CROSS JOIN (VALUES ('maker'), ('model'), ('firmware'), ('os'), ('virtual'), ('serial'), ('asset')) AS k (fact)
LEFT JOIN device_facts f ON f.org_id = d.org_id AND f.device_id = d.device_id AND f.fact = k.fact
LEFT JOIN LATERAL (
    SELECT x.value FROM device_fact_choices x
    WHERE x.org_id = d.org_id AND x.fact = k.fact AND (x.device_id = d.device_id
        OR NOT x.set_aside AND x.device_id IN (SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = d.org_id AND a.new_device_id = d.device_id))
    ORDER BY x.device_id = d.device_id DESC, x.chosen_at DESC, x.device_id LIMIT 1) c ON true
-- What's left of a person's word in device_facts, after they took it back or the device was taken apart, is nobody's.
WHERE c.value IS NOT NULL OR f.clue <> 'user';

-- A neighbor is also who has the MAC address that it announces for its port, and what it says over LLDP-MED counts.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION classify_neighbor_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND (NEW.mac, NEW.port_mac, NEW.capabilities, NEW.description, NEW.system_name, NEW.med, NEW.current, NEW.remote_device_id IS NULL)
            IS NOT DISTINCT FROM (OLD.mac, OLD.port_mac, OLD.capabilities, OLD.description, OLD.system_name, OLD.med, OLD.current, OLD.remote_device_id IS NULL)
            AND (NEW.current OR NEW.last_seen = OLD.last_seen) THEN
        RETURN NULL;
    END IF;
    -- One that's long gone is deleted. If the device has gone quiet as well, there's nothing newer to
    -- go by, and it stays what it was until it comes back.
    PERFORM public.classify_again(coalesce(NEW.org_id, OLD.org_id), ARRAY(SELECT m.device_id FROM public.device_macs m JOIN public.devices d USING (org_id, device_id)
        WHERE m.org_id = coalesce(NEW.org_id, OLD.org_id) AND m.mac IN (NEW.mac, OLD.mac, NEW.port_mac, OLD.port_mac) AND (TG_OP <> 'DELETE' OR OLD.current OR d.status = 'active')));
    RETURN NULL;
END
$$;

CREATE OR REPLACE FUNCTION classify_moved() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    at public.locations%ROWTYPE;
BEGIN
    IF TG_OP = 'UPDATE' AND (NEW.infrastructure_device_id, NEW.port) = (OLD.infrastructure_device_id, OLD.port) THEN
        RETURN NULL;
    END IF;
    IF TG_OP = 'DELETE' THEN
        at := OLD;
    ELSE
        at := NEW;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM public.infrastructure_neighbors n WHERE n.org_id = at.org_id AND (n.mac = at.mac OR n.port_mac = at.mac)) THEN
        RETURN NULL;
    END IF;
    -- Who has the address of a neighbor's port only counts while the neighbor's own isn't there. One that's gone and was quiet stays
    -- what it was, as in classify_neighbor_changed.
    PERFORM public.classify_again(at.org_id, ARRAY(SELECT m.device_id FROM public.device_macs m JOIN public.devices d USING (org_id, device_id)
        WHERE m.org_id = at.org_id AND (TG_OP <> 'DELETE' OR d.status = 'active')
            AND (m.mac = at.mac OR m.mac IN (SELECT n.port_mac FROM public.infrastructure_neighbors n WHERE n.org_id = at.org_id AND n.mac = at.mac))));
    RETURN NULL;
END
$$;
-- +goose StatementEnd
DROP TRIGGER classify_moved ON locations;
CREATE TRIGGER classify_moved AFTER INSERT OR UPDATE OR DELETE ON locations FOR EACH ROW EXECUTE FUNCTION classify_moved();

-- +goose Down
DROP TRIGGER classify_moved ON locations;
CREATE TRIGGER classify_moved AFTER INSERT OR UPDATE ON locations FOR EACH ROW EXECUTE FUNCTION classify_moved();
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION classify_neighbor_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND (NEW.mac, NEW.capabilities, NEW.description, NEW.system_name, NEW.current)
            IS NOT DISTINCT FROM (OLD.mac, OLD.capabilities, OLD.description, OLD.system_name, OLD.current)
            AND (NEW.current OR NEW.last_seen = OLD.last_seen) THEN
        RETURN NULL;
    END IF;
    -- One that's long gone is deleted. If the device has gone quiet as well, there's nothing newer to
    -- go by, and it stays what it was until it comes back.
    PERFORM classify_again(coalesce(NEW.org_id, OLD.org_id), ARRAY(SELECT m.device_id FROM device_macs m JOIN devices d USING (org_id, device_id)
        WHERE m.org_id = coalesce(NEW.org_id, OLD.org_id) AND m.mac IN (NEW.mac, OLD.mac) AND (TG_OP <> 'DELETE' OR OLD.current OR d.status = 'active')));
    RETURN NULL;
END
$$;

CREATE OR REPLACE FUNCTION classify_moved() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND (NEW.infrastructure_device_id, NEW.port) = (OLD.infrastructure_device_id, OLD.port)
            OR NOT EXISTS (SELECT 1 FROM infrastructure_neighbors n WHERE n.org_id = NEW.org_id AND n.mac = NEW.mac) THEN
        RETURN NULL;
    END IF;
    PERFORM classify_again(NEW.org_id, ARRAY(SELECT m.device_id FROM device_macs m WHERE m.org_id = NEW.org_id AND m.mac = NEW.mac));
    RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE OR REPLACE VIEW device_facts_now WITH (security_invoker = true) AS
SELECT d.org_id, d.device_id, k.fact, coalesce(c.value, f.value) AS value,
    CASE WHEN c.value IS NULL THEN f.several ELSE '{}' END AS several,
    CASE WHEN c.value IS NULL THEN f.confidence ELSE 1 END AS confidence,
    c.value IS NULL AND f.probably AS probably,
    -- The version is the one of what the rules found, so it only goes with that.
    -- Of virtual, it's how sure the rules are, and a person's word is certain.
    CASE WHEN c.value IS NULL OR c.value = f.value AND k.fact <> 'virtual' THEN f.version ELSE '' END AS version,
    CASE WHEN c.value IS NULL OR c.value = f.value THEN f.built_on ELSE '' END AS built_on,
    CASE WHEN c.value IS NULL OR c.value = f.value THEN f.built_on_version ELSE '' END AS built_on_version,
    CASE WHEN c.value IS NULL THEN f.clue ELSE 'user' END AS clue,
    CASE WHEN c.value IS NULL THEN f.place ELSE '{}' END AS place,
    CASE WHEN c.value IS NULL THEN f.rule ELSE '' END AS rule,
    coalesce(f.reasons, '[]') AS reasons
FROM devices d
CROSS JOIN (VALUES ('maker'), ('model'), ('firmware'), ('os'), ('virtual')) AS k (fact)
LEFT JOIN device_facts f ON f.org_id = d.org_id AND f.device_id = d.device_id AND f.fact = k.fact
LEFT JOIN LATERAL (
    SELECT x.value FROM device_fact_choices x
    WHERE x.org_id = d.org_id AND x.fact = k.fact AND (x.device_id = d.device_id
        OR NOT x.set_aside AND x.device_id IN (SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = d.org_id AND a.new_device_id = d.device_id))
    ORDER BY x.device_id = d.device_id DESC, x.chosen_at DESC, x.device_id LIMIT 1) c ON true
-- What's left of a person's word in device_facts, after they took it back or the device was taken apart, is nobody's.
WHERE c.value IS NOT NULL OR f.clue <> 'user';

DELETE FROM device_facts WHERE fact IN ('serial', 'asset');
ALTER TABLE device_facts DROP CONSTRAINT device_facts_fact_check,
    ADD CONSTRAINT device_facts_fact_check CHECK (fact IN ('maker', 'model', 'firmware', 'os', 'virtual'));
