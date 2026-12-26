-- systemd-resolved makes up names for its default gateway and for its own addresses. An eye that asked through it brought them
-- along, and they were taken for the device's. Those that are there go. A device's name is worked out again from the lookups that are
-- kept with its addresses, so they go there as well. The index follows when the devices are seen again.

-- +goose Up
DELETE FROM device_names WHERE source = 'rdns' AND name IN ('_gateway', '_outbound', '_localdnsstub', '_localdnsproxy');
DELETE FROM device_name_history WHERE source = 'rdns' AND name IN ('_gateway', '_outbound', '_localdnsstub', '_localdnsproxy');

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION pg_temp.without_nobodys(list jsonb) RETURNS jsonb LANGUAGE sql AS $$
    -- A lookup without any name says that there's none, which is right.
    SELECT coalesce(jsonb_agg(CASE WHEN l.x -> 'names' IS NULL THEN l.x WHEN rest.names IS NULL THEN l.x - 'names' ELSE jsonb_set(l.x, '{names}', rest.names) END ORDER BY l.n), '[]')
    FROM jsonb_array_elements(list) WITH ORDINALITY l (x, n)
    CROSS JOIN LATERAL (SELECT jsonb_agg(v.name ORDER BY v.n) AS names
        FROM jsonb_array_elements_text(CASE jsonb_typeof(l.x -> 'names') WHEN 'array' THEN l.x -> 'names' ELSE '[]' END) WITH ORDINALITY v (name, n)
        WHERE v.name NOT IN ('_gateway', '_outbound', '_localdnsstub', '_localdnsproxy')) rest
$$;
-- +goose StatementEnd
UPDATE bindings SET lookups = pg_temp.without_nobodys(lookups) WHERE lookups::text ~ '"_(gateway|outbound|localdnsstub|localdnsproxy)"';
UPDATE addresses SET waiting_lookups = pg_temp.without_nobodys(waiting_lookups), apart_lookups = pg_temp.without_nobodys(apart_lookups)
    WHERE waiting_lookups::text ~ '"_(gateway|outbound|localdnsstub|localdnsproxy)"' OR apart_lookups::text ~ '"_(gateway|outbound|localdnsstub|localdnsproxy)"';
-- It would be there for as long as the session, and so in the way of whoever goes through this twice in one.
-- The version before never sees it: it's only there while this runs.
DROP FUNCTION pg_temp.without_nobodys(jsonb);

-- +goose Down
SELECT 1;
