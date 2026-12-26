-- +goose Up
-- Starts from: view:device_whose_choices_now 10eb3180647d
-- Starts from: view:device_whose_now 4b1df614aabf
-- The same as before, but worked out for the devices that somebody asks about. DISTINCT ON did it for every device there is first.
CREATE OR REPLACE VIEW device_whose_choices_now WITH (security_invoker = true) AS
SELECT d.org_id, d.device_id, k.fact, c.value, c.person, c.chosen_by, c.chosen_at
FROM devices d
CROSS JOIN (VALUES ('ownership'), ('person')) AS k (fact)
CROSS JOIN LATERAL (
    SELECT x.value, x.person, x.chosen_by, x.chosen_at FROM (
        SELECT 0 AS part, o.value, o.person, o.chosen_by, o.chosen_at, o.device_id FROM device_whose_choices o
        WHERE o.org_id = d.org_id AND o.device_id = d.device_id AND o.fact = k.fact AND NOT o.set_aside
        UNION ALL
        SELECT 1, p.value, p.person, p.chosen_by, p.chosen_at, p.device_id FROM device_aliases a
        JOIN device_whose_choices p ON p.org_id = a.org_id AND p.device_id = a.old_device_id AND p.fact = k.fact AND NOT p.set_aside
        WHERE a.org_id = d.org_id AND a.new_device_id = d.device_id) x
    ORDER BY x.part, x.chosen_at DESC, x.device_id LIMIT 1) c;
-- It says that again and doesn't read the view above: Postgres would work out all of that one before it joins it.
CREATE OR REPLACE VIEW device_whose_now WITH (security_invoker = true) AS
SELECT d.org_id, d.device_id, coalesce(o.value, w.ownership, 'unknown') AS ownership, o.value IS NOT NULL AS ownership_chosen,
    coalesce(p.value, w.account, '') AS account, CASE WHEN p.value IS NOT NULL THEN p.person ELSE coalesce(w.person, '') END AS person, p.value IS NOT NULL AS person_chosen
FROM devices d
LEFT JOIN device_whose w ON w.org_id = d.org_id AND w.device_id = d.device_id
LEFT JOIN LATERAL (
    SELECT x.value, x.person FROM (
        SELECT 0 AS part, o.value, o.person, o.chosen_at, o.device_id FROM device_whose_choices o
        WHERE o.org_id = d.org_id AND o.device_id = d.device_id AND o.fact = 'ownership' AND NOT o.set_aside
        UNION ALL
        SELECT 1, p.value, p.person, p.chosen_at, p.device_id FROM device_aliases a
        JOIN device_whose_choices p ON p.org_id = a.org_id AND p.device_id = a.old_device_id AND p.fact = 'ownership' AND NOT p.set_aside
        WHERE a.org_id = d.org_id AND a.new_device_id = d.device_id) x
    ORDER BY x.part, x.chosen_at DESC, x.device_id LIMIT 1) o ON true
LEFT JOIN LATERAL (
    SELECT x.value, x.person FROM (
        SELECT 0 AS part, o.value, o.person, o.chosen_at, o.device_id FROM device_whose_choices o
        WHERE o.org_id = d.org_id AND o.device_id = d.device_id AND o.fact = 'person' AND NOT o.set_aside
        UNION ALL
        SELECT 1, p.value, p.person, p.chosen_at, p.device_id FROM device_aliases a
        JOIN device_whose_choices p ON p.org_id = a.org_id AND p.device_id = a.old_device_id AND p.fact = 'person' AND NOT p.set_aside
        WHERE a.org_id = d.org_id AND a.new_device_id = d.device_id) x
    ORDER BY x.part, x.chosen_at DESC, x.device_id LIMIT 1) p ON true
WHERE w.device_id IS NOT NULL OR o.value IS NOT NULL OR p.value IS NOT NULL;
-- For a person's page, which is asked for by name.
CREATE INDEX signin_seen_name ON signin_seen (org_id, lower(account)) WHERE kind = 'person';

-- +goose Down
DROP INDEX signin_seen_name;
CREATE OR REPLACE VIEW device_whose_choices_now WITH (security_invoker = true) AS
SELECT DISTINCT ON (d.org_id, d.device_id, c.fact) d.org_id, d.device_id, c.fact, c.value, c.person, c.chosen_by, c.chosen_at
FROM devices d
JOIN device_whose_choices c ON c.org_id = d.org_id AND (c.device_id = d.device_id
    OR c.device_id IN (SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = d.org_id AND a.new_device_id = d.device_id))
WHERE NOT c.set_aside
ORDER BY d.org_id, d.device_id, c.fact, c.device_id = d.device_id DESC, c.chosen_at DESC, c.device_id;
CREATE OR REPLACE VIEW device_whose_now WITH (security_invoker = true) AS
SELECT d.org_id, d.device_id, coalesce(o.value, w.ownership, 'unknown') AS ownership, o.value IS NOT NULL AS ownership_chosen,
    coalesce(p.value, w.account, '') AS account, CASE WHEN p.value IS NOT NULL THEN p.person ELSE coalesce(w.person, '') END AS person, p.value IS NOT NULL AS person_chosen
FROM devices d
LEFT JOIN device_whose w ON w.org_id = d.org_id AND w.device_id = d.device_id
LEFT JOIN device_whose_choices_now o ON o.org_id = d.org_id AND o.device_id = d.device_id AND o.fact = 'ownership'
LEFT JOIN device_whose_choices_now p ON p.org_id = d.org_id AND p.device_id = d.device_id AND p.fact = 'person'
WHERE w.device_id IS NOT NULL OR o.value IS NOT NULL OR p.value IS NOT NULL;
