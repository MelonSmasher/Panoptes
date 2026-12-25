-- +goose Up

-- What people said about a device that's a part of another one now stays with it, so that it's still there if somebody
-- takes the two apart again. It's set aside once somebody leaves the whole to the rules again. That only counts while
-- it's a part.
ALTER TABLE device_fact_choices ADD COLUMN set_aside boolean NOT NULL DEFAULT false;

CREATE OR REPLACE VIEW device_fact_choices_now WITH (security_invoker = true) AS
SELECT DISTINCT ON (d.org_id, d.device_id, c.fact) d.org_id, d.device_id, c.fact, c.value, c.chosen_by, c.chosen_at
FROM devices d
JOIN device_fact_choices c ON c.org_id = d.org_id AND (c.device_id = d.device_id
    OR NOT c.set_aside AND c.device_id IN (SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = d.org_id AND a.new_device_id = d.device_id))
ORDER BY d.org_id, d.device_id, c.fact, c.device_id = d.device_id DESC, c.chosen_at DESC, c.device_id;

-- What's known about each device: what people said, or else what the rules say. Whoever shows it or searches in it reads
-- this and not device_facts, where a version from before people could say anything overwrites their word.
CREATE VIEW device_facts_now WITH (security_invoker = true) AS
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
GRANT SELECT ON device_facts_now TO panoptes_app;

-- +goose Down
DROP VIEW device_facts_now;
-- The version before took these away at once.
DELETE FROM device_fact_choices WHERE set_aside;
CREATE OR REPLACE VIEW device_fact_choices_now WITH (security_invoker = true) AS
SELECT DISTINCT ON (d.org_id, d.device_id, c.fact) d.org_id, d.device_id, c.fact, c.value, c.chosen_by, c.chosen_at
FROM devices d
JOIN device_fact_choices c ON c.org_id = d.org_id AND (c.device_id = d.device_id
    OR c.device_id IN (SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = d.org_id AND a.new_device_id = d.device_id))
ORDER BY d.org_id, d.device_id, c.fact, c.device_id = d.device_id DESC, c.chosen_at DESC, c.device_id;
ALTER TABLE device_fact_choices DROP COLUMN set_aside;
