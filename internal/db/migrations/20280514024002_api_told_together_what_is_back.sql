-- +goose Up
SET LOCAL lock_timeout = '3s';

-- Gear that Panoptes took out of service itself and that's back, until people are told: with one message for all of a site.
CREATE TABLE public.gear_back (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    address                  inet        NOT NULL,
    -- Why it's called something else now, or nothing.
    why                      text        NOT NULL,
    back_at                  timestamptz NOT NULL,
    PRIMARY KEY (org_id, infrastructure_device_id),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES public.infrastructure_devices ON DELETE CASCADE
);
GRANT SELECT, INSERT, UPDATE, DELETE ON public.gear_back TO panoptes_app;

-- +goose Down
DROP TABLE public.gear_back;
