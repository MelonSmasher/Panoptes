-- +goose Up

-- Somebody has said something of devices that were like that already. That's no change, and can't be undone. But whoever
-- takes back an earlier one mustn't take that back as well.
--
-- What came later goes by seq and never by the time: a clock can be set back, and two servers' clocks differ. Whoever says
-- something about a device has its lock, so for one device the numbers are in the order in which it happened.
ALTER TABLE device_batch_changes ADD COLUMN already boolean NOT NULL DEFAULT false, ADD COLUMN seq bigint GENERATED ALWAYS AS IDENTITY;
ALTER TABLE device_edits ADD COLUMN seq bigint GENERATED ALWAYS AS IDENTITY;
-- 0: all of them were like that already.
ALTER TABLE device_batches DROP CONSTRAINT device_batches_devices_check, ADD CHECK (devices >= 0);

-- +goose Down
DELETE FROM device_batch_changes WHERE already;
DELETE FROM device_batches WHERE devices = 0;
ALTER TABLE device_batches DROP CONSTRAINT device_batches_devices_check, ADD CHECK (devices > 0);
ALTER TABLE device_batch_changes DROP COLUMN already, DROP COLUMN seq;
ALTER TABLE device_edits DROP COLUMN seq;
