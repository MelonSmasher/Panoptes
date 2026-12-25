-- +goose Up
-- What has been chosen for each device, together with what was chosen for the ones that have been
-- merged into it. If any of them is to be left alone, so is this one, until someone says otherwise.
-- For the rest, its own row counts.
CREATE VIEW enrichment_choices WITH (security_invoker = true) AS
SELECT e.org_id, coalesce(a.new_device_id, e.device_id) AS device_id, bool_or(e.off) AS off,
    (array_agg(e.every ORDER BY a.new_device_id NULLS FIRST, e.device_id))[1] AS every,
    (array_agg(e.profile ORDER BY a.new_device_id NULLS FIRST, e.device_id))[1] AS profile
FROM enrichment_settings e LEFT JOIN device_aliases a ON a.org_id = e.org_id AND a.old_device_id = e.device_id
GROUP BY e.org_id, coalesce(a.new_device_id, e.device_id);

GRANT SELECT ON enrichment_choices TO panoptes_app;

-- +goose Down
DROP VIEW enrichment_choices;
