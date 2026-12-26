-- +goose Up
SET LOCAL lock_timeout = '3s';

-- Ingest writes these in this order. If its older version still runs, neither waits for the other.
LOCK TABLE infrastructure_devices, infrastructure_hardware, infrastructure_snmp, eye_heartbeats IN ACCESS EXCLUSIVE MODE;
ALTER TABLE infrastructure_snmp
    -- The MAC addresses that the device has listed itself in a signed reading, and that an eye has seen at its address. If it answers
    -- with another engine, its login only goes there if one of these has the address.
    ADD COLUMN own_macs      macaddr[] NOT NULL DEFAULT '{}',
    -- What the eye's newest config says about that.
    ADD COLUMN told_own_macs macaddr[] NOT NULL DEFAULT '{}',
    ADD COLUMN told_tied     boolean   NOT NULL DEFAULT false;
GRANT UPDATE (own_macs, told_own_macs, told_tied) ON infrastructure_snmp TO panoptes_app;

-- Whether the eye looks who has the address before it sends a login to another engine. Older ones don't.
ALTER TABLE eye_heartbeats ADD COLUMN asks_for_own_macs boolean NOT NULL DEFAULT false;

-- The engine IDs that a device had before, with the same hardware. Some make up another one whenever they start.
CREATE TABLE infrastructure_former_engines (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    engine_id                bytea       NOT NULL,
    gone_at                  timestamptz NOT NULL,
    PRIMARY KEY (org_id, infrastructure_device_id, gone_at),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
);
GRANT SELECT, INSERT, UPDATE, DELETE ON infrastructure_former_engines TO panoptes_app;

-- +goose StatementBegin
CREATE FUNCTION infrastructure_engine_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO public.infrastructure_former_engines (org_id, infrastructure_device_id, engine_id, gone_at)
        VALUES (NEW.org_id, NEW.infrastructure_device_id, OLD.engine_id, greatest(NEW.last_at, NEW.identity_at)) ON CONFLICT DO NOTHING;
    -- One that does it at each start does it for good.
    DELETE FROM public.infrastructure_former_engines WHERE org_id = NEW.org_id AND infrastructure_device_id = NEW.infrastructure_device_id
        AND gone_at NOT IN (SELECT gone_at FROM public.infrastructure_former_engines WHERE org_id = NEW.org_id AND infrastructure_device_id = NEW.infrastructure_device_id ORDER BY gone_at DESC LIMIT 20);
    RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE TRIGGER infrastructure_engine_changed AFTER UPDATE OF engine_id ON infrastructure_hardware
    FOR EACH ROW WHEN (OLD.engine_id IS NOT NULL AND NEW.engine_id IS NOT NULL AND OLD.engine_id <> NEW.engine_id)
    EXECUTE FUNCTION infrastructure_engine_changed();

-- +goose Down
SET LOCAL lock_timeout = '3s';
LOCK TABLE infrastructure_devices, infrastructure_hardware, infrastructure_snmp, eye_heartbeats IN ACCESS EXCLUSIVE MODE;
DROP TRIGGER infrastructure_engine_changed ON infrastructure_hardware;
DROP FUNCTION infrastructure_engine_changed();
DROP TABLE infrastructure_former_engines;
ALTER TABLE eye_heartbeats DROP COLUMN asks_for_own_macs;
ALTER TABLE infrastructure_snmp DROP COLUMN told_tied, DROP COLUMN told_own_macs, DROP COLUMN own_macs;
