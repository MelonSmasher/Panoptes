-- +goose Up

-- Starts from: view:device_facts_now 45feda8658e4

-- Whether a device is a virtual machine, and on what: a key of classify.Hypervisors, "other" if nobody knows, and "no" if
-- somebody says that it's none. Its version is "probably" if only that is uncertain, and not that it's one. It's no type, because a virtual firewall is a firewall.
ALTER TABLE device_facts DROP CONSTRAINT device_facts_fact_check;
ALTER TABLE device_facts ADD CONSTRAINT device_facts_fact_check CHECK (fact IN ('maker', 'model', 'firmware', 'os', 'virtual'));
ALTER TABLE device_fact_choices DROP CONSTRAINT device_fact_choices_fact_check;
ALTER TABLE device_fact_choices ADD CONSTRAINT device_fact_choices_fact_check CHECK (fact IN ('maker', 'model', 'os', 'virtual'));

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

-- What a polled computer calls its network cards says what it runs on. Of a switch's ports, none has such a name.
-- +goose StatementBegin
CREATE FUNCTION classify_interface_told() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM public.classify_again(coalesce(NEW.org_id, OLD.org_id), ARRAY(SELECT i.device_id FROM public.infrastructure_devices i
        WHERE i.org_id = coalesce(NEW.org_id, OLD.org_id) AND i.infrastructure_device_id = coalesce(NEW.infrastructure_device_id, OLD.infrastructure_device_id)));
    RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER classify_interface_new AFTER INSERT ON infrastructure_interfaces FOR EACH ROW
    WHEN (NEW.name || ' ' || NEW.description ~* 'vmxnet|vmware|virtio|red hat|hyper-v|xen|citrix pv|xcp-ng') EXECUTE FUNCTION classify_interface_told();
CREATE TRIGGER classify_interface_changed AFTER UPDATE OF name, description ON infrastructure_interfaces FOR EACH ROW
    WHEN ((NEW.name, NEW.description) <> (OLD.name, OLD.description)
        AND NEW.name || ' ' || OLD.name || ' ' || NEW.description || ' ' || OLD.description ~* 'vmxnet|vmware|virtio|red hat|hyper-v|xen|citrix pv|xcp-ng') EXECUTE FUNCTION classify_interface_told();
CREATE TRIGGER classify_interface_gone AFTER DELETE ON infrastructure_interfaces FOR EACH ROW
    WHEN (OLD.name || ' ' || OLD.description ~* 'vmxnet|vmware|virtio|red hat|hyper-v|xen|citrix pv|xcp-ng') EXECUTE FUNCTION classify_interface_told();

-- +goose Down
DROP TRIGGER classify_interface_new ON infrastructure_interfaces;
DROP TRIGGER classify_interface_changed ON infrastructure_interfaces;
DROP TRIGGER classify_interface_gone ON infrastructure_interfaces;
DROP FUNCTION classify_interface_told();
CREATE OR REPLACE VIEW device_facts_now WITH (security_invoker = true) AS
SELECT d.org_id, d.device_id, k.fact, coalesce(c.value, f.value) AS value,
    CASE WHEN c.value IS NULL THEN f.several ELSE '{}' END AS several,
    CASE WHEN c.value IS NULL THEN f.confidence ELSE 1 END AS confidence,
    c.value IS NULL AND f.probably AS probably,
    -- The version is the one of what the rules found, so it only goes with that.
    CASE WHEN c.value IS NULL OR c.value = f.value THEN f.version ELSE '' END AS version,
    CASE WHEN c.value IS NULL OR c.value = f.value THEN f.built_on ELSE '' END AS built_on,
    CASE WHEN c.value IS NULL OR c.value = f.value THEN f.built_on_version ELSE '' END AS built_on_version,
    CASE WHEN c.value IS NULL THEN f.clue ELSE 'user' END AS clue,
    CASE WHEN c.value IS NULL THEN f.place ELSE '{}' END AS place,
    CASE WHEN c.value IS NULL THEN f.rule ELSE '' END AS rule,
    coalesce(f.reasons, '[]') AS reasons
FROM devices d
CROSS JOIN (VALUES ('maker'), ('model'), ('firmware'), ('os')) AS k (fact)
LEFT JOIN device_facts f ON f.org_id = d.org_id AND f.device_id = d.device_id AND f.fact = k.fact
LEFT JOIN LATERAL (
    SELECT x.value FROM device_fact_choices x
    WHERE x.org_id = d.org_id AND x.fact = k.fact AND (x.device_id = d.device_id
        OR NOT x.set_aside AND x.device_id IN (SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = d.org_id AND a.new_device_id = d.device_id))
    ORDER BY x.device_id = d.device_id DESC, x.chosen_at DESC, x.device_id LIMIT 1) c ON true
-- What's left of a person's word in device_facts, after they took it back or the device was taken apart, is nobody's.
WHERE c.value IS NOT NULL OR f.clue <> 'user';

DELETE FROM device_fact_choices WHERE fact = 'virtual';
DELETE FROM device_facts WHERE fact = 'virtual';
ALTER TABLE device_facts DROP CONSTRAINT device_facts_fact_check;
ALTER TABLE device_facts ADD CONSTRAINT device_facts_fact_check CHECK (fact IN ('maker', 'model', 'firmware', 'os'));
ALTER TABLE device_fact_choices DROP CONSTRAINT device_fact_choices_fact_check;
ALTER TABLE device_fact_choices ADD CONSTRAINT device_fact_choices_fact_check CHECK (fact IN ('maker', 'model', 'os'));
