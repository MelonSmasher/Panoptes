-- +goose Up

-- Who made the device, by the config that its eye has. Some makers' devices say their version in a place of their own, and the eye only
-- asks there if it's told so. Empty: it isn't.
ALTER TABLE infrastructure_snmp ADD COLUMN told_maker text NOT NULL DEFAULT '';
GRANT UPDATE (told_maker) ON infrastructure_snmp TO panoptes_app;

-- The same for storage that's read by itself, and what it has said there. The version has the name of the system in front.
ALTER TABLE single_approvals ADD COLUMN told_maker text NOT NULL DEFAULT '', ADD COLUMN said_model text NOT NULL DEFAULT '', ADD COLUMN said_version text NOT NULL DEFAULT '';

-- An eye that gets new keys loses its approvals while only pg_catalog is on the path, and classify_again names its table without a schema.
-- +goose StatementBegin
CREATE FUNCTION classify_box_changed() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    PERFORM public.classify_again(OLD.org_id, ARRAY[OLD.device_id]);
    RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER classify_box_changed AFTER UPDATE OF said_model, said_version ON single_approvals FOR EACH ROW
    WHEN ((OLD.said_model, OLD.said_version) IS DISTINCT FROM (NEW.said_model, NEW.said_version)) EXECUTE FUNCTION classify_box_changed();
CREATE TRIGGER classify_box_gone AFTER DELETE ON single_approvals FOR EACH ROW WHEN (OLD.said_version <> '') EXECUTE FUNCTION classify_box_changed();

-- +goose Down
DROP TRIGGER classify_box_gone ON single_approvals;
DROP TRIGGER classify_box_changed ON single_approvals;
DROP FUNCTION classify_box_changed();
ALTER TABLE single_approvals DROP COLUMN told_maker, DROP COLUMN said_model, DROP COLUMN said_version;
ALTER TABLE infrastructure_snmp DROP COLUMN told_maker;
