-- +goose Up

-- Names that only differ in their case are the same to whoever reads them, and to searches. Where
-- there are such, all but the oldest get the end of their ID behind the name.
UPDATE address_spaces t SET name = t.name || ' ' || right(t.address_space_id, 6)
WHERE EXISTS (SELECT 1 FROM address_spaces o WHERE o.org_id = t.org_id AND lower(o.name) = lower(t.name)
    AND (o.created_at, o.address_space_id) < (t.created_at, t.address_space_id));
UPDATE sites t SET name = t.name || ' ' || right(t.site_id, 6)
WHERE EXISTS (SELECT 1 FROM sites o WHERE o.org_id = t.org_id AND lower(o.name) = lower(t.name)
    AND (o.created_at, o.site_id) < (t.created_at, t.site_id));
UPDATE eyes t SET name = t.name || ' ' || right(t.eye_id, 6)
WHERE EXISTS (SELECT 1 FROM eyes o WHERE o.org_id = t.org_id AND lower(o.name) = lower(t.name)
    AND (o.created_at, o.eye_id) < (t.created_at, t.eye_id));

CREATE UNIQUE INDEX address_spaces_name ON address_spaces (org_id, lower(name));
CREATE UNIQUE INDEX sites_name ON sites (org_id, lower(name));
CREATE UNIQUE INDEX eyes_name ON eyes (org_id, lower(name));

-- +goose Down
DROP INDEX eyes_name;
DROP INDEX sites_name;
DROP INDEX address_spaces_name;
