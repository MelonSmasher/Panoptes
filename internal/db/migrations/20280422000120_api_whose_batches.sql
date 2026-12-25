-- +goose Up
-- Saying whose many devices are is a change of many like any other, so it can be taken back like one.
ALTER TABLE device_batches DROP CONSTRAINT device_batches_what_check,
    ADD CONSTRAINT device_batches_what_check CHECK (what IN ('tagged', 'untagged', 'known', 'not_known', 'whose')),
    -- For "whose": which facts were said, as in device_whose_choices. Not what: that has names, which have to go with the devices.
    ADD COLUMN facts text[] CHECK ((facts IS NULL) = (what <> 'whose' OR undoes IS NOT NULL));
ALTER TABLE device_batch_changes
    -- What was said of it, by fact. Empty: that it's up to the sign-ins.
    ADD COLUMN said jsonb,
    -- The rows of device_whose_choices that counted before, also those of what's a part of the device.
    ADD COLUMN before jsonb;

-- +goose Down
UPDATE device_edits e SET batch_id = NULL FROM device_batches b WHERE b.org_id = e.org_id AND b.batch_id = e.batch_id AND b.what = 'whose';
DELETE FROM device_batch_changes c USING device_batches b WHERE b.org_id = c.org_id AND b.batch_id = c.batch_id AND b.what = 'whose';
DELETE FROM device_batches WHERE what = 'whose' AND undoes IS NOT NULL;
DELETE FROM device_batches WHERE what = 'whose';
ALTER TABLE device_batch_changes DROP COLUMN before, DROP COLUMN said;
ALTER TABLE device_batches DROP COLUMN facts, DROP CONSTRAINT device_batches_what_check,
    ADD CONSTRAINT device_batches_what_check CHECK (what IN ('tagged', 'untagged', 'known', 'not_known'));
