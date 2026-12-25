-- +goose Up
ALTER TABLE classify_queue ADD COLUMN user_edit boolean NOT NULL DEFAULT false;

-- A noisy device that keeps changing what it says mustn't make us classify and index it over and over.
-- pace_until is the leaky-bucket virtual time; wait_at is when to look at it again if something arrived while it was
-- cooling down.
ALTER TABLE device_types
    ADD COLUMN pace_until timestamptz,
    ADD COLUMN wait_at timestamptz,
    ADD COLUMN wait_baseline boolean NOT NULL DEFAULT false;
CREATE INDEX device_types_wait ON device_types (wait_at) WHERE wait_at IS NOT NULL;

-- +goose Down
-- The previous worker only knows about the queue. Preserve a concurrent non-baseline request.
INSERT INTO classify_queue (org_id, device_id, baseline)
SELECT org_id, device_id, wait_baseline FROM device_types WHERE wait_at IS NOT NULL ORDER BY 1, 2
ON CONFLICT (org_id, device_id) DO UPDATE
SET baseline = classify_queue.baseline AND EXCLUDED.baseline, stamp = EXCLUDED.stamp;
ALTER TABLE classify_queue DROP COLUMN user_edit;
DROP INDEX device_types_wait;
ALTER TABLE device_types DROP COLUMN wait_baseline, DROP COLUMN wait_at, DROP COLUMN pace_until;
