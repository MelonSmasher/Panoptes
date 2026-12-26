-- Starts from: constraint:device_fact_choices.device_fact_choices_fact_check 92f4057a20b7
-- Starts from: constraint:device_facts.device_facts_fact_check 68b5a8ab3aea
-- Starts from: view:device_facts_now 2553da43a983

-- +goose Up

-- Whether a device answers for others, and with what: a key of internal/classify/proxies, "other" if nobody knows, and "no" if
-- somebody says that it doesn't. It's something that it does, so it's no type.
ALTER TABLE device_facts DROP CONSTRAINT device_facts_fact_check,
    ADD CONSTRAINT device_facts_fact_check CHECK (fact IN ('maker', 'model', 'firmware', 'os', 'virtual', 'serial', 'asset', 'reverse_proxy'));
ALTER TABLE device_fact_choices DROP CONSTRAINT device_fact_choices_fact_check,
    ADD CONSTRAINT device_fact_choices_fact_check CHECK (fact IN ('maker', 'model', 'os', 'virtual', 'reverse_proxy'));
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
CROSS JOIN (VALUES ('maker'), ('model'), ('firmware'), ('os'), ('virtual'), ('serial'), ('asset'), ('reverse_proxy')) AS k (fact)
LEFT JOIN device_facts f ON f.org_id = d.org_id AND f.device_id = d.device_id AND f.fact = k.fact
LEFT JOIN LATERAL (
    SELECT x.value FROM device_fact_choices x
    WHERE x.org_id = d.org_id AND x.fact = k.fact AND (x.device_id = d.device_id
        OR NOT x.set_aside AND x.device_id IN (SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = d.org_id AND a.new_device_id = d.device_id))
    ORDER BY x.device_id = d.device_id DESC, x.chosen_at DESC, x.device_id LIMIT 1) c ON true
-- What's left of a person's word in device_facts, after they took it back or the device was taken apart, is nobody's.
WHERE c.value IS NOT NULL OR f.clue <> 'user';

-- +goose Down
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

DELETE FROM device_fact_choices WHERE fact = 'reverse_proxy';
DELETE FROM device_facts WHERE fact = 'reverse_proxy';
ALTER TABLE device_facts DROP CONSTRAINT device_facts_fact_check,
    ADD CONSTRAINT device_facts_fact_check CHECK (fact IN ('maker', 'model', 'firmware', 'os', 'virtual', 'serial', 'asset'));
ALTER TABLE device_fact_choices DROP CONSTRAINT device_fact_choices_fact_check,
    ADD CONSTRAINT device_fact_choices_fact_check CHECK (fact IN ('maker', 'model', 'os', 'virtual'));
