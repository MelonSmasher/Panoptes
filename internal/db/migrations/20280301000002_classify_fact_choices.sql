-- +goose Up

-- What people say about a device besides its type: who made it, which model it is, and what it runs. It comes before
-- whatever the rules work out, and stays until somebody takes it back.
CREATE TABLE device_fact_choices (
    org_id    text        NOT NULL,
    device_id text        NOT NULL,
    fact      text        NOT NULL CHECK (fact IN ('maker', 'model', 'os')),
    value     text        NOT NULL CHECK (value <> ''),
    chosen_by text        NOT NULL,
    chosen_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, device_id, fact),
    FOREIGN KEY (org_id, device_id) REFERENCES devices,
    FOREIGN KEY (org_id, chosen_by) REFERENCES users (org_id, user_id)
);

-- The one that counts for each device and fact. If several devices that were merged had one, its own counts, and then the
-- newest.
CREATE VIEW device_fact_choices_now WITH (security_invoker = true) AS
SELECT DISTINCT ON (d.org_id, d.device_id, c.fact) d.org_id, d.device_id, c.fact, c.value, c.chosen_by, c.chosen_at
FROM devices d
JOIN device_fact_choices c ON c.org_id = d.org_id AND (c.device_id = d.device_id
    OR c.device_id IN (SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = d.org_id AND a.new_device_id = d.device_id))
ORDER BY d.org_id, d.device_id, c.fact, c.device_id = d.device_id DESC, c.chosen_at DESC, c.device_id;

CREATE TRIGGER classify_fact_choice_changed AFTER INSERT OR UPDATE OR DELETE ON device_fact_choices FOR EACH ROW EXECUTE FUNCTION classify_choice_changed();

-- That's something that people have decided about a device, so nothing hides or deletes it by itself. The rest is as it was.
CREATE OR REPLACE FUNCTION is_kept(p_org text, p_device text) RETURNS boolean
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
                OR EXISTS (SELECT 1 FROM device_fact_choices c WHERE c.org_id = p_org AND c.device_id = x.id)
                -- Scanned differently from others, or not at all.
                OR EXISTS (SELECT 1 FROM enrichment_settings e WHERE e.org_id = p_org AND e.device_id = x.id)
                -- Somebody has said that a port is really its own.
                OR EXISTS (SELECT 1 FROM own_ports o WHERE o.org_id = p_org AND o.device_id = x.id)
                OR EXISTS (SELECT 1 FROM vuln_suppressions v WHERE v.org_id = p_org AND v.device_id = x.id AND v.ended_at IS NULL))
$$;

GRANT SELECT, INSERT, UPDATE, DELETE ON device_fact_choices TO panoptes_app;
GRANT SELECT ON device_fact_choices_now TO panoptes_app;

-- +goose Down
CREATE OR REPLACE FUNCTION is_kept(p_org text, p_device text) RETURNS boolean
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
                -- Somebody has said that a port is really its own.
                OR EXISTS (SELECT 1 FROM own_ports o WHERE o.org_id = p_org AND o.device_id = x.id)
                OR EXISTS (SELECT 1 FROM vuln_suppressions v WHERE v.org_id = p_org AND v.device_id = x.id AND v.ended_at IS NULL))
$$;
DROP VIEW device_fact_choices_now;
DROP TABLE device_fact_choices;
