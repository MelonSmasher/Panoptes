-- +goose Up
SET LOCAL lock_timeout = '3s';

-- When several switches go quiet together, look for a different switch that this eye
-- kept reading throughout the last fortnight. Reads before a reassignment don't count.
ALTER TABLE infrastructure_state ADD COLUMN read_here_days datemultirange NOT NULL DEFAULT '{}',
    ADD COLUMN last_read_eye_id text,
    ADD COLUMN fell_together boolean NOT NULL DEFAULT false;

-- Until the first new reading, use the last known assignment. Keep this
-- historical identifier even if the eye itself is later removed.
UPDATE infrastructure_state t SET last_read_eye_id = coalesce(d.poller_eye_id, d.last_poller_eye_id)
FROM infrastructure_devices d WHERE (t.org_id, t.infrastructure_device_id) = (d.org_id, d.infrastructure_device_id)
    AND t.answered_at IS NOT NULL;

-- +goose StatementBegin
CREATE FUNCTION gear_read_days() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    today date := (NEW.read_here_at AT TIME ZONE 'UTC')::date;
BEGIN
    IF NEW.answered_at IS NOT NULL AND (TG_OP = 'INSERT' OR NEW.answered_at IS DISTINCT FROM OLD.answered_at) THEN
        NEW.fell_together := false;
        SELECT d.poller_eye_id INTO NEW.last_read_eye_id FROM public.infrastructure_devices d
        WHERE d.org_id = NEW.org_id AND d.infrastructure_device_id = NEW.infrastructure_device_id;
    END IF;
    IF today IS NULL THEN
        NEW.read_here_days := '{}';
    ELSIF NOT NEW.read_here_days @> today THEN
        NEW.read_here_days := (NEW.read_here_days + datemultirange(daterange(today, today, '[]')))
            * datemultirange(daterange(today - 14, today, '[]'));
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER gear_read_days BEFORE INSERT OR UPDATE OF read_here_at, answered_at ON infrastructure_state
    FOR EACH ROW EXECUTE FUNCTION gear_read_days();

-- +goose Down
DROP TRIGGER gear_read_days ON infrastructure_state;
DROP FUNCTION gear_read_days();
ALTER TABLE infrastructure_state DROP COLUMN read_here_days, DROP COLUMN last_read_eye_id, DROP COLUMN fell_together;
