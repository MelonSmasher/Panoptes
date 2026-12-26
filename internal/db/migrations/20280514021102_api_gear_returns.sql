-- +goose Up
SET LOCAL lock_timeout = '3s';

-- Remember the last signed change of owner at this address. A second
-- change in the opposite direction identifies a pair that takes turns.
ALTER TABLE public.infrastructure_devices ADD COLUMN followed_id text,
    ADD FOREIGN KEY (org_id, followed_id) REFERENCES public.infrastructure_devices (org_id, infrastructure_device_id) ON DELETE SET NULL (followed_id);
GRANT UPDATE (followed_id) ON public.infrastructure_devices TO panoptes_app;

-- What Panoptes takes out of service itself always has a way back: its network finds it again, or its last eye asks at its old
-- address once a day. That can be gone later, because its eye is shut out, say. After a day without one, it's back in service.
ALTER TABLE public.infrastructure_devices
    -- Whether there's a way back, and since when that has been so without a break. NULL: nobody has looked yet.
    ADD COLUMN way_back boolean,
    ADD COLUMN way_back_since timestamptz,
    -- Since when it's back in service without having been read. Older than its last answer: it has been read since.
    ADD COLUMN unheard_since timestamptz;
GRANT UPDATE (way_back, way_back_since, unheard_since) ON public.infrastructure_devices TO panoptes_app;

-- +goose StatementBegin
CREATE FUNCTION public.gear_left_address() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE public.infrastructure_devices
       SET partner_id = CASE WHEN infrastructure_device_id <> OLD.infrastructure_device_id AND partner_id <> OLD.infrastructure_device_id THEN partner_id END,
           followed_id = CASE WHEN infrastructure_device_id <> OLD.infrastructure_device_id AND followed_id <> OLD.infrastructure_device_id THEN followed_id END
     WHERE org_id = OLD.org_id AND (partner_id = OLD.infrastructure_device_id OR followed_id = OLD.infrastructure_device_id
       OR (infrastructure_device_id = OLD.infrastructure_device_id AND (partner_id IS NOT NULL OR followed_id IS NOT NULL)));
    RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE TRIGGER gear_left_address AFTER UPDATE ON public.infrastructure_devices
    FOR EACH ROW WHEN ((OLD.address_space_id,OLD.address) IS DISTINCT FROM (NEW.address_space_id,NEW.address)
       OR (NEW.out_of_service_at IS NOT NULL AND NEW.retired_after IS NULL AND (OLD.out_of_service_at IS NULL OR OLD.retired_after IS NOT NULL)))
    EXECUTE FUNCTION public.gear_left_address();

-- A daily check never has the ID of a device. Nothing it reads becomes
-- history, even if it does turn out to be the device we're looking for.
CREATE TABLE public.gear_daily (
    org_id text NOT NULL,
    infrastructure_device_id text NOT NULL,
    eye_id text NOT NULL,
    try_id text NOT NULL,
    asked_at timestamptz NOT NULL,
    -- While its login is being changed, the one that worked last and the new one take turns.
    new_login boolean NOT NULL DEFAULT false,
    -- A last reading can be between the last report and the decision.
    -- It was already sent, never ask for it under the old assignment.
    last_version bigint,
    last_report timestamptz,
    closed boolean NOT NULL DEFAULT false,
    conflict boolean NOT NULL DEFAULT false,
    -- What answers there instead: another SNMPv3 engine, or somebody who turns down the login.
    said text NOT NULL DEFAULT '' CHECK (said IN ('', 'other', 'refused')),
    boots bigint,
    started_at timestamptz,
    system_at timestamptz,
    interfaces_at timestamptz,
    serial_numbers text[] NOT NULL DEFAULT '{}',
    port_macs macaddr[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (org_id,infrastructure_device_id),
    UNIQUE (org_id,try_id),
    FOREIGN KEY (org_id,infrastructure_device_id) REFERENCES public.infrastructure_devices ON DELETE CASCADE,
    FOREIGN KEY (org_id,eye_id) REFERENCES public.eyes ON DELETE CASCADE
);
GRANT SELECT, INSERT, UPDATE, DELETE ON public.gear_daily TO panoptes_app;
CREATE INDEX gear_daily_open ON public.gear_daily (org_id,eye_id) WHERE NOT closed;

-- After a downgrade, the automatic stops were recovered from the log.
-- Whoever a person has kept out since is out for good.
UPDATE public.infrastructure_devices d SET retired_after = NULL
 WHERE d.retired_after IS NOT NULL AND EXISTS (SELECT FROM public.audit_log a WHERE a.org_id = d.org_id AND a.object_kind = 'switch' AND a.object_id = d.infrastructure_device_id
    AND a.action = 'switch.out_of_service' AND a.actor_kind <> 'nobody' AND a.at >= d.out_of_service_at);

-- +goose Down
UPDATE public.eyes e SET config_incomplete_since=coalesce(config_incomplete_since,now())
 WHERE EXISTS (SELECT FROM public.gear_daily g WHERE g.org_id=e.org_id AND g.eye_id=e.eye_id AND NOT g.closed);
DROP TABLE public.gear_daily;
DROP TRIGGER gear_left_address ON public.infrastructure_devices;
DROP FUNCTION public.gear_left_address();
ALTER TABLE public.infrastructure_devices DROP COLUMN followed_id, DROP COLUMN way_back, DROP COLUMN way_back_since, DROP COLUMN unheard_since;
