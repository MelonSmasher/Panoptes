-- +goose Up
SET LOCAL lock_timeout = '3s';

-- How long after its last check gear that Panoptes took out of service itself is asked again because a sweep has heard somebody at its address. An hour
-- at least, and longer each time that nothing has come of it.
ALTER TABLE public.gear_daily ADD COLUMN heard_wait interval NOT NULL DEFAULT '0';

-- +goose Down
ALTER TABLE public.gear_daily DROP COLUMN heard_wait;
