-- +goose Up

-- Starts from: function:is_kept bbf156893b1e
-- What people have entered or confirmed keeps a device, for as long as it stands. A maker, a model or a system that somebody has left to the
-- rules again doesn't, and neither does that a device is another one than some other: that says nothing about either being needed.
CREATE OR REPLACE FUNCTION is_kept(p_org text, p_device text) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT EXISTS (SELECT 1 FROM devices d WHERE d.org_id = p_org AND d.device_id = p_device AND (d.known OR d.notes <> '' OR d.kind = 'infrastructure'))
        OR EXISTS (SELECT 1 FROM single_approvals a WHERE a.org_id = p_org AND a.device_id = p_device)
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
                -- Unless somebody has left it to the rules again since. device_fact_choices_now says the same.
                OR EXISTS (SELECT 1 FROM device_fact_choices c WHERE c.org_id = p_org AND c.device_id = x.id AND (c.device_id = p_device OR NOT c.set_aside))
                -- A rule match alone says nothing. An explicit refusal does.
                OR EXISTS (SELECT 1 FROM tag_rule_exceptions e JOIN tag_rules r USING (org_id, rule_id)
                    WHERE e.org_id = p_org AND e.device_id = x.id AND r.deleted_at IS NULL)
                -- Scanned differently from others, or not at all.
                OR EXISTS (SELECT 1 FROM enrichment_settings e WHERE e.org_id = p_org AND e.device_id = x.id)
                -- Somebody has said that a port is really its own.
                OR EXISTS (SELECT 1 FROM own_ports o WHERE o.org_id = p_org AND o.device_id = x.id)
                -- Somebody has decided about pictures of its screen or its camera.
                OR EXISTS (SELECT 1 FROM picture_choices p WHERE p.org_id = p_org AND p.device_id = x.id)
                OR EXISTS (SELECT 1 FROM vuln_suppressions v WHERE v.org_id = p_org AND v.device_id = x.id AND v.ended_at IS NULL))
$$;

-- +goose Down
CREATE OR REPLACE FUNCTION is_kept(p_org text, p_device text) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT EXISTS (SELECT 1 FROM devices d WHERE d.org_id = p_org AND d.device_id = p_device AND (d.known OR d.notes <> '' OR d.kind = 'infrastructure'))
        OR EXISTS (SELECT 1 FROM single_approvals a WHERE a.org_id = p_org AND a.device_id = p_device)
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
                OR EXISTS (SELECT 1 FROM device_fact_choices c WHERE c.org_id = p_org AND c.device_id = x.id)
                -- A rule match alone says nothing. An explicit refusal does.
                OR EXISTS (SELECT 1 FROM tag_rule_exceptions e JOIN tag_rules r USING (org_id, rule_id)
                    WHERE e.org_id = p_org AND e.device_id = x.id AND r.deleted_at IS NULL)
                OR EXISTS (SELECT 1 FROM device_decisions d WHERE d.org_id=p_org AND d.kind='apart'
                    AND d.undone_at IS NULL AND x.id IN (d.device_id,d.other_device_id))
                -- Scanned differently from others, or not at all.
                OR EXISTS (SELECT 1 FROM enrichment_settings e WHERE e.org_id = p_org AND e.device_id = x.id)
                -- Somebody has said that a port is really its own.
                OR EXISTS (SELECT 1 FROM own_ports o WHERE o.org_id = p_org AND o.device_id = x.id)
                -- Somebody has decided about pictures of its screen or its camera.
                OR EXISTS (SELECT 1 FROM picture_choices p WHERE p.org_id = p_org AND p.device_id = x.id)
                OR EXISTS (SELECT 1 FROM vuln_suppressions v WHERE v.org_id = p_org AND v.device_id = x.id AND v.ended_at IS NULL))
$$;
