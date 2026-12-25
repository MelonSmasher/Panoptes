-- +goose Up

-- A switch, router or access point that isn't in use any more. No eye reads it, it's not on the map or in the settings,
-- and its name and address are free for another. All that's known of it stays, and so does its place in the inventory.
-- It isn't the same as a device that's hidden, whose status in devices is "retired": that's any device that nobody has
-- seen for long.
ALTER TABLE infrastructure_devices
    ADD COLUMN out_of_service_at timestamptz,
    -- The eye that read it, which reads it again if it's brought back.
    ADD COLUMN last_poller_eye_id text,
    ADD CONSTRAINT infrastructure_devices_last_poller FOREIGN KEY (org_id, last_poller_eye_id) REFERENCES eyes ON DELETE SET NULL (last_poller_eye_id);

-- The names stay, because the api turns them into messages.
ALTER TABLE infrastructure_devices DROP CONSTRAINT infrastructure_devices_one_per_name, DROP CONSTRAINT infrastructure_devices_one_per_address;
CREATE UNIQUE INDEX infrastructure_devices_one_per_name ON infrastructure_devices (org_id, name) WHERE out_of_service_at IS NULL;
CREATE UNIQUE INDEX infrastructure_devices_one_per_address ON infrastructure_devices (org_id, address_space_id, address) WHERE out_of_service_at IS NULL;

-- What an eye reads is in service, whoever says so: the version before doesn't know the column.
-- +goose StatementBegin
CREATE FUNCTION infrastructure_in_service() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.out_of_service_at IS NOT NULL AND OLD.out_of_service_at IS NULL THEN
        NEW.last_poller_eye_id := coalesce(OLD.poller_eye_id, NEW.last_poller_eye_id);
        NEW.poller_eye_id := NULL;
    ELSIF NEW.poller_eye_id IS NOT NULL THEN
        NEW.out_of_service_at := NULL;
        NEW.last_poller_eye_id := NULL;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER infrastructure_in_service BEFORE INSERT OR UPDATE ON infrastructure_devices FOR EACH ROW EXECUTE FUNCTION infrastructure_in_service();

GRANT UPDATE (out_of_service_at, last_poller_eye_id) ON infrastructure_devices TO panoptes_app;

-- +goose Down
DROP TRIGGER infrastructure_in_service ON infrastructure_devices;
DROP FUNCTION infrastructure_in_service();
DROP INDEX infrastructure_devices_one_per_name, infrastructure_devices_one_per_address;
ALTER TABLE infrastructure_devices
    ADD CONSTRAINT infrastructure_devices_one_per_name UNIQUE (org_id, name),
    ADD CONSTRAINT infrastructure_devices_one_per_address UNIQUE (org_id, address_space_id, address),
    DROP COLUMN out_of_service_at, DROP COLUMN last_poller_eye_id;
