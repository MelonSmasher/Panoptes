-- What's in a polled device's tables counts now, and not just that it answered. That can change with any
-- reading, so it's looked at again with the first one of each table, and then every hour.

-- +goose Up
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION classify_polled() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND (NEW.description, NEW.object_id, NEW.system_name, NEW.forwarding_at IS NULL, NEW.interfaces_at IS NULL, NEW.addresses_at IS NULL,
                NEW.neighbors_at IS NULL, date_trunc('hour', NEW.answered_at, 'UTC'))
            IS NOT DISTINCT FROM (OLD.description, OLD.object_id, OLD.system_name, OLD.forwarding_at IS NULL, OLD.interfaces_at IS NULL, OLD.addresses_at IS NULL,
                OLD.neighbors_at IS NULL, date_trunc('hour', OLD.answered_at, 'UTC')) THEN
        RETURN NULL;
    END IF;
    PERFORM classify_again(NEW.org_id, ARRAY(SELECT i.device_id FROM infrastructure_devices i
        WHERE i.org_id = NEW.org_id AND i.infrastructure_device_id = NEW.infrastructure_device_id));
    RETURN NULL;
END
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION classify_polled() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND (NEW.description, NEW.object_id, NEW.system_name, NEW.forwarding_at IS NULL)
            IS NOT DISTINCT FROM (OLD.description, OLD.object_id, OLD.system_name, OLD.forwarding_at IS NULL) THEN
        RETURN NULL;
    END IF;
    PERFORM classify_again(NEW.org_id, ARRAY(SELECT i.device_id FROM infrastructure_devices i
        WHERE i.org_id = NEW.org_id AND i.infrastructure_device_id = NEW.infrastructure_device_id));
    RETURN NULL;
END
$$;
-- +goose StatementEnd
