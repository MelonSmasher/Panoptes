-- +goose Up
SET LOCAL lock_timeout = '3s';

-- A person can take a device out of service permanently. Only a device
-- retired automatically has a number of silent days and can return by itself.
ALTER TABLE infrastructure_devices ADD COLUMN retired_after integer CHECK (retired_after > 0),
    ADD COLUMN retirement_question text, ADD COLUMN retirement_waiting_since timestamptz, ADD COLUMN partner_id text,
    ADD FOREIGN KEY (org_id, partner_id) REFERENCES infrastructure_devices (org_id, infrastructure_device_id) ON DELETE SET NULL (partner_id);
GRANT UPDATE (retired_after, retirement_question, retirement_waiting_since, partner_id) ON public.infrastructure_devices TO panoptes_app;

-- A downgrade removes the column. Recover automatic stops that still
-- have their own audit entry, without changing a later manual stop.
UPDATE infrastructure_devices d SET retired_after=(a.details->>'silent_days')::integer
FROM audit_log a WHERE a.org_id=d.org_id AND a.object_id=d.infrastructure_device_id AND a.object_kind='switch'
    AND a.at=d.out_of_service_at AND a.action='switch.out_of_service' AND a.actor_kind='nobody'
    AND a.details->>'silent_days' ~ '^[1-9][0-9]{0,8}$';

-- +goose StatementBegin
CREATE FUNCTION public.gear_back_in_service() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.out_of_service_at IS NULL THEN NEW.retired_after := NULL; END IF;
    IF NEW.out_of_service_at IS NOT NULL OR
        (NEW.address, NEW.address_space_id, NEW.poller_eye_id, NEW.displaced_at)
        IS DISTINCT FROM (OLD.address, OLD.address_space_id, OLD.poller_eye_id, OLD.displaced_at) THEN
        NEW.retirement_question := NULL;
        NEW.retirement_waiting_since := NULL;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER retirement_status BEFORE UPDATE ON public.infrastructure_devices
    FOR EACH ROW EXECUTE FUNCTION public.gear_back_in_service();

-- +goose Down
DROP TRIGGER retirement_status ON public.infrastructure_devices;
DROP FUNCTION public.gear_back_in_service();
ALTER TABLE infrastructure_devices DROP COLUMN partner_id, DROP COLUMN retirement_waiting_since, DROP COLUMN retirement_question, DROP COLUMN retired_after;
