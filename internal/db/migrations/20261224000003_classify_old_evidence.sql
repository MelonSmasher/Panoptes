-- +goose Up

-- What's old stops to count, and then the device has to be looked at again, though nothing new has
-- come. "Old" is 30 days here, like the constant recent in internal/classify/devices.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION classify_announced() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    -- The same again, unless it makes another one too old.
    IF TG_OP = 'UPDATE' AND NEW.said = OLD.said AND NOT EXISTS (SELECT 1 FROM device_announcements o WHERE o.org_id = NEW.org_id AND o.mac = NEW.mac
            AND o.heard_at <= NEW.heard_at - interval '30 days' AND o.heard_at > OLD.heard_at - interval '30 days') THEN
        RETURN NULL;
    END IF;
    PERFORM classify_again(NEW.org_id, ARRAY(SELECT m.device_id FROM device_macs m
        WHERE m.org_id = NEW.org_id AND m.mac = NEW.mac AND m.address_space_id IN ('', NEW.address_space_id)));
    RETURN NULL;
END
$$;

CREATE OR REPLACE FUNCTION classify_neighbor_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND (NEW.mac, NEW.capabilities, NEW.description, NEW.system_name, NEW.current)
            IS NOT DISTINCT FROM (OLD.mac, OLD.capabilities, OLD.description, OLD.system_name, OLD.current) THEN
        RETURN NULL;
    END IF;
    -- One that's long gone is deleted. If the device has gone quiet as well, there's nothing newer to
    -- go by, and it stays what it was until it comes back.
    PERFORM classify_again(coalesce(NEW.org_id, OLD.org_id), ARRAY(SELECT m.device_id FROM device_macs m JOIN devices d USING (org_id, device_id)
        WHERE m.org_id = coalesce(NEW.org_id, OLD.org_id) AND m.mac IN (NEW.mac, OLD.mac) AND (TG_OP <> 'DELETE' OR OLD.current OR d.status = 'active')));
    RETURN NULL;
END
$$;

CREATE FUNCTION classify_device_returned() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM classify_again(NEW.org_id, ARRAY[NEW.device_id]);
    RETURN NULL;
END
$$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION classify_device_returned FROM PUBLIC;

DROP TRIGGER classify_neighbor_changed ON infrastructure_neighbors;
CREATE TRIGGER classify_neighbor_changed AFTER INSERT OR UPDATE OR DELETE ON infrastructure_neighbors FOR EACH ROW EXECUTE FUNCTION classify_neighbor_changed();
CREATE TRIGGER classify_device_returned AFTER UPDATE OF status ON devices FOR EACH ROW
    WHEN (OLD.status = 'stale' AND NEW.status = 'active') EXECUTE FUNCTION classify_device_returned();

-- A device can change its type as often as it likes. People only hear of that once a day.
ALTER TABLE device_types
    -- When people were last told.
    ADD COLUMN told_at timestamptz,
    -- When to tell them that the type is another one by now. NULL: they know, or it isn't known.
    ADD COLUMN tell_at timestamptz,
    -- Then it's no news either: see classify_queue.
    ADD COLUMN tell_baseline boolean NOT NULL DEFAULT false;
CREATE INDEX device_types_tell ON device_types (tell_at) WHERE tell_at IS NOT NULL;

-- Devices with something new go before those that are only looked at again.
DROP INDEX classify_queue_order;
CREATE INDEX classify_queue_order ON classify_queue (baseline, stamp);

-- +goose Down
DROP INDEX classify_queue_order;
CREATE INDEX classify_queue_order ON classify_queue (stamp);
ALTER TABLE device_types DROP COLUMN tell_baseline, DROP COLUMN tell_at, DROP COLUMN told_at;
DROP TRIGGER classify_device_returned ON devices;
DROP FUNCTION classify_device_returned();
DROP TRIGGER classify_neighbor_changed ON infrastructure_neighbors;
CREATE TRIGGER classify_neighbor_changed AFTER INSERT OR UPDATE ON infrastructure_neighbors FOR EACH ROW EXECUTE FUNCTION classify_neighbor_changed();
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION classify_neighbor_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.mac IS NULL OR TG_OP = 'UPDATE' AND (NEW.mac, NEW.capabilities, NEW.description, NEW.system_name)
            IS NOT DISTINCT FROM (OLD.mac, OLD.capabilities, OLD.description, OLD.system_name) THEN
        RETURN NULL;
    END IF;
    PERFORM classify_again(NEW.org_id, ARRAY(SELECT m.device_id FROM device_macs m WHERE m.org_id = NEW.org_id AND m.mac = NEW.mac));
    RETURN NULL;
END
$$;
CREATE OR REPLACE FUNCTION classify_announced() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.said = OLD.said THEN
        RETURN NULL;
    END IF;
    PERFORM classify_again(NEW.org_id, ARRAY(SELECT m.device_id FROM device_macs m
        WHERE m.org_id = NEW.org_id AND m.mac = NEW.mac AND m.address_space_id IN ('', NEW.address_space_id)));
    RETURN NULL;
END
$$;
-- +goose StatementEnd
