-- +goose Up
CREATE TABLE single_approvals (
 org_id text NOT NULL, device_id text NOT NULL, generation text NOT NULL UNIQUE,
 address_space_id text NOT NULL, ip inet NOT NULL, port integer NOT NULL CHECK(port BETWEEN 1 AND 65535),
 eye_id text NOT NULL, login_id text NOT NULL CHECK(login_id <> ''), kind integer NOT NULL CHECK(kind BETWEEN 1 AND 3),
 v3 boolean NOT NULL, approved_mac macaddr, engine_id bytea, issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 stamps jsonb NOT NULL DEFAULT '{}',
 high_sequence numeric(20) NOT NULL DEFAULT 0, auth_failed boolean NOT NULL DEFAULT false,
 PRIMARY KEY(org_id,device_id), UNIQUE(org_id,address_space_id,ip), UNIQUE(org_id,generation),
 FOREIGN KEY(org_id,device_id) REFERENCES devices,
 FOREIGN KEY(org_id,eye_id) REFERENCES eyes
);
CREATE INDEX single_by_eye ON single_approvals(org_id,eye_id);
CREATE TABLE single_values (
 org_id text NOT NULL, device_id text NOT NULL, boots bigint NOT NULL,
 readings jsonb NOT NULL,
 PRIMARY KEY(org_id,device_id),
 FOREIGN KEY(org_id,device_id) REFERENCES single_approvals ON DELETE CASCADE
);
GRANT SELECT, INSERT, UPDATE, DELETE ON single_approvals,single_values TO panoptes_app;
ALTER TABLE snapshot_chunks ADD COLUMN single_generation text,
 ADD CONSTRAINT chunks_single_approval FOREIGN KEY(org_id,single_generation) REFERENCES single_approvals(org_id,generation) ON DELETE CASCADE;
CREATE INDEX chunks_single ON snapshot_chunks(org_id,single_generation) WHERE single_generation IS NOT NULL;
INSERT INTO device_stores (table_name,fate,place,condition,changes) VALUES
 ('single_values','goes',0,'t.device_id IN (SELECT device_id FROM parts)',''),
 ('single_approvals','goes',0,'t.device_id IN (SELECT device_id FROM parts)','');

-- Record the old eye before the approval disappears, even during deletion.
-- +goose StatementBegin
CREATE FUNCTION single_refresh() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE public.eyes SET config_incomplete_since=now()
 WHERE org_id=OLD.org_id AND eye_id=OLD.eye_id AND config_incomplete_since IS NULL;
 RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER single_refresh AFTER DELETE OR UPDATE OF auth_failed,engine_id ON single_approvals
 FOR EACH ROW EXECUTE FUNCTION single_refresh();

-- +goose StatementBegin
CREATE FUNCTION single_end() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_TABLE_NAME='device_aliases' THEN
  IF TG_OP<>'INSERT' THEN
   DELETE FROM public.single_approvals WHERE org_id=OLD.org_id AND device_id IN (OLD.old_device_id,OLD.new_device_id);
  END IF;
  IF TG_OP<>'DELETE' THEN
   DELETE FROM public.single_approvals WHERE org_id=NEW.org_id AND device_id IN (NEW.old_device_id,NEW.new_device_id);
  END IF;
 ELSIF TG_TABLE_NAME IN ('device_decisions','parted_devices') THEN
  DELETE FROM public.single_approvals WHERE org_id=NEW.org_id AND device_id IN (NEW.device_id,NEW.other_device_id);
 ELSIF TG_TABLE_NAME='eye_keys' THEN
  DELETE FROM public.single_approvals WHERE org_id=OLD.org_id AND eye_id=OLD.eye_id;
 ELSIF TG_TABLE_NAME='addresses' THEN
  DELETE FROM public.single_approvals WHERE (NOT v3 OR engine_id IS NULL) AND org_id=NEW.org_id AND address_space_id=NEW.address_space_id AND ip=NEW.ip;
 ELSIF TG_TABLE_NAME='bindings' THEN
  DELETE FROM public.single_approvals WHERE org_id=NEW.org_id AND address_space_id=NEW.address_space_id AND ip=NEW.ip
   AND (device_id IS DISTINCT FROM NEW.device_id OR approved_mac IS DISTINCT FROM NEW.mac OR (NEW.contested AND (NOT v3 OR engine_id IS NULL)));
 ELSIF TG_TABLE_NAME='infrastructure_devices' THEN
  DELETE FROM public.single_approvals WHERE org_id=NEW.org_id AND (device_id=NEW.device_id OR (address_space_id=NEW.address_space_id AND ip=NEW.address));
 ELSE
  DELETE FROM public.single_approvals WHERE org_id=NEW.org_id AND address_space_id=NEW.address_space_id AND ip=NEW.ip;
 END IF;
 RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER single_end AFTER INSERT OR UPDATE OR DELETE ON device_aliases FOR EACH ROW EXECUTE FUNCTION single_end();
CREATE TRIGGER single_end AFTER INSERT OR UPDATE OF undone_at ON device_decisions FOR EACH ROW WHEN (NEW.kind<>'apart') EXECUTE FUNCTION single_end();
CREATE TRIGGER single_end AFTER INSERT ON parted_devices FOR EACH ROW EXECUTE FUNCTION single_end();
CREATE TRIGGER single_end AFTER UPDATE OF approved,revoked_at OR DELETE ON eye_keys FOR EACH ROW EXECUTE FUNCTION single_end();
CREATE TRIGGER single_end AFTER INSERT OR UPDATE OF contest_until ON addresses FOR EACH ROW WHEN (NEW.contest_until='infinity') EXECUTE FUNCTION single_end();
CREATE TRIGGER single_end AFTER INSERT OR UPDATE OF device_id,mac,contested,closed_at ON bindings FOR EACH ROW WHEN (NEW.closed_at IS NULL) EXECUTE FUNCTION single_end();
CREATE TRIGGER single_end AFTER INSERT OR UPDATE OF device_id,address,address_space_id ON infrastructure_devices FOR EACH ROW EXECUTE FUNCTION single_end();
CREATE TRIGGER single_end AFTER INSERT OR UPDATE ON infrastructure_addresses FOR EACH ROW EXECUTE FUNCTION single_end();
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
                -- Somebody has decided about pictures of its screen or its camera.
                OR EXISTS (SELECT 1 FROM picture_choices p WHERE p.org_id = p_org AND p.device_id = x.id)
                OR EXISTS (SELECT 1 FROM vuln_suppressions v WHERE v.org_id = p_org AND v.device_id = x.id AND v.ended_at IS NULL))
$$;
DROP TRIGGER single_end ON device_aliases;
DROP TRIGGER single_end ON device_decisions;
DROP TRIGGER single_end ON parted_devices;
DROP TRIGGER single_end ON eye_keys;
DROP TRIGGER single_end ON addresses;
DROP TRIGGER single_end ON bindings;
DROP TRIGGER single_end ON infrastructure_devices;
DROP TRIGGER single_end ON infrastructure_addresses;
DROP FUNCTION single_end();
DELETE FROM device_stores WHERE table_name IN ('single_values','single_approvals');
DELETE FROM snapshot_chunks WHERE single_generation IS NOT NULL;
ALTER TABLE snapshot_chunks DROP COLUMN single_generation;
DROP TABLE single_values,single_approvals;
DROP FUNCTION single_refresh();
