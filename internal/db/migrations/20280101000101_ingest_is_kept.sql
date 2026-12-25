-- +goose Up

-- Whether a device means something to people, so that nothing hides or deletes it by itself. That's so for whatever
-- somebody has decided about it, and for the organization's switches, routers and access points. What was decided about
-- one that's a part of it now counts too.
CREATE FUNCTION is_kept(p_org text, p_device text) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT EXISTS (SELECT 1 FROM devices d WHERE d.org_id = p_org AND d.device_id = p_device AND (d.known OR d.notes <> '' OR d.kind = 'infrastructure'))
        OR EXISTS (SELECT 1 FROM device_tags t WHERE t.org_id = p_org AND t.device_id = p_device)
        OR EXISTS (SELECT 1 FROM device_names n WHERE n.org_id = p_org AND n.device_id = p_device AND n.source = 'user')
        -- Merged with another one, or split off from it.
        OR EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = p_org AND m.device_id = p_device AND m.by_hand)
        -- One that's in the settings, whether or not anybody reads it. Before it has answered for the first time, that
        -- only shows by its address.
        OR EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = p_org AND i.device_id = p_device)
        OR EXISTS (SELECT 1 FROM bindings b JOIN infrastructure_devices i ON i.org_id = b.org_id AND i.address_space_id = b.address_space_id AND i.address = b.ip
            WHERE b.org_id = p_org AND b.device_id = p_device AND b.closed_at IS NULL AND i.device_id IS NULL)
        OR EXISTS (
            SELECT 1 FROM (SELECT p_device AS id UNION ALL SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = p_org AND a.new_device_id = p_device) x
            WHERE EXISTS (SELECT 1 FROM device_type_choices c WHERE c.org_id = p_org AND c.device_id = x.id)
                -- Scanned differently from others, or not at all.
                OR EXISTS (SELECT 1 FROM enrichment_settings e WHERE e.org_id = p_org AND e.device_id = x.id)
                OR EXISTS (SELECT 1 FROM vuln_suppressions v WHERE v.org_id = p_org AND v.device_id = x.id AND v.ended_at IS NULL))
$$;

GRANT EXECUTE ON FUNCTION is_kept TO panoptes_app;

-- +goose Down
DROP FUNCTION is_kept;
