-- +goose Up
ALTER TABLE single_approvals ADD COLUMN disks jsonb NOT NULL DEFAULT '{}',
 ADD COLUMN disks_forgotten boolean NOT NULL DEFAULT false,
 ADD COLUMN projection jsonb, ADD COLUMN last_read_at timestamptz,
 ADD COLUMN refresh_after timestamptz;
UPDATE single_approvals SET refresh_after=now() WHERE stamps<>'{}';

-- A recent drained consumer is required before silence means a device is late.
CREATE TABLE single_caught_up (
 singleton boolean PRIMARY KEY CHECK(singleton), since timestamptz NOT NULL, seen timestamptz NOT NULL
);
GRANT SELECT, INSERT, UPDATE, DELETE ON single_caught_up TO panoptes_app;

-- One bounded map of full table indexes per rule and approval. Both parents
-- can disappear independently. No crossing history survives either one.
CREATE TABLE single_alerts (
 org_id text NOT NULL, device_id text NOT NULL, generation text NOT NULL,
 rule_id text NOT NULL, states jsonb NOT NULL,
 PRIMARY KEY(org_id,generation,rule_id),
 FOREIGN KEY(org_id,generation) REFERENCES single_approvals(org_id,generation) ON DELETE CASCADE,
 FOREIGN KEY(org_id,rule_id) REFERENCES alert_rules ON DELETE CASCADE
);
CREATE INDEX single_alert_rule ON single_alerts(org_id,rule_id);
-- Defer taking the device lock until after the approval transaction. Inventory
-- changes lock a device before they invalidate its approvals.
CREATE TABLE single_reindex (
 org_id text NOT NULL, device_id text NOT NULL,
 PRIMARY KEY(org_id,device_id)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON single_alerts,single_reindex TO panoptes_app;
INSERT INTO device_stores (table_name,fate,place,condition,changes) VALUES
 ('single_alerts','goes',0,'t.device_id IN (SELECT device_id FROM parts)',''),
 ('single_reindex','goes',0,'t.device_id IN (SELECT device_id FROM parts)','');
INSERT INTO single_reindex SELECT org_id,device_id FROM single_values;

-- +goose StatementBegin
CREATE FUNCTION single_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 INSERT INTO public.single_reindex VALUES (OLD.org_id,OLD.device_id)
 ON CONFLICT DO NOTHING;
 RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER single_changed AFTER UPDATE OF projection,disks ON single_approvals
 FOR EACH ROW WHEN (OLD.projection IS DISTINCT FROM NEW.projection OR OLD.disks IS DISTINCT FROM NEW.disks)
 EXECUTE FUNCTION single_changed();
CREATE TRIGGER single_removed AFTER DELETE ON single_approvals
 FOR EACH ROW EXECUTE FUNCTION single_changed();

-- +goose StatementBegin
CREATE FUNCTION single_forget_rule() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_TABLE_NAME='alert_rules' THEN
  DELETE FROM public.single_alerts WHERE org_id=OLD.org_id AND rule_id=OLD.rule_id;
 ELSE
  DELETE FROM public.single_alerts a USING public.alert_rules r
  WHERE r.org_id=OLD.org_id AND r.search_id=OLD.search_id AND a.org_id=r.org_id AND a.rule_id=r.rule_id;
 END IF;
 RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER single_rule_edit AFTER UPDATE OF enabled,search_id,mode ON alert_rules
 FOR EACH ROW WHEN ((OLD.enabled,OLD.search_id,OLD.mode) IS DISTINCT FROM (NEW.enabled,NEW.search_id,NEW.mode))
 EXECUTE FUNCTION single_forget_rule();
CREATE TRIGGER single_search_edit AFTER UPDATE OF normalized ON saved_searches
 FOR EACH ROW WHEN (OLD.normalized IS DISTINCT FROM NEW.normalized) EXECUTE FUNCTION single_forget_rule();

-- +goose Down
DROP TRIGGER single_search_edit ON saved_searches;
DROP TRIGGER single_rule_edit ON alert_rules;
DROP FUNCTION single_forget_rule();
DROP TRIGGER single_removed ON single_approvals;
DROP TRIGGER single_changed ON single_approvals;
DROP FUNCTION single_changed();
DELETE FROM device_stores WHERE table_name IN ('single_alerts','single_reindex');
DROP TABLE single_alerts,single_reindex,single_caught_up;
ALTER TABLE single_approvals DROP COLUMN disks, DROP COLUMN disks_forgotten, DROP COLUMN projection, DROP COLUMN last_read_at, DROP COLUMN refresh_after;
