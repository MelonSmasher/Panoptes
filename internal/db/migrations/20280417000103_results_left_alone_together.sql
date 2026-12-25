-- Several devices in a network that are left alone make one alert, and not one each. And people hear of a device the first time that it stops
-- answering, and not only once it's left alone.

-- +goose Up
SET LOCAL lock_timeout = '3s';

ALTER TABLE device_block_state
    -- When it was first noticed that it's left alone. A single one waits a day for others.
    ADD COLUMN off_seen_at timestamptz,
    -- The network that people were told about instead of this device alone.
    ADD COLUMN told_network cidr,
    -- The last harm that people have heard of.
    ADD COLUMN told_harm_at timestamptz,
    -- When its first scan ended with this switched on. From then on, it waits for the others in its range, but not for good.
    ADD COLUMN first_scan_at timestamptz;

-- +goose Down
SET LOCAL lock_timeout = '3s';
ALTER TABLE device_block_state DROP COLUMN first_scan_at, DROP COLUMN told_harm_at, DROP COLUMN told_network, DROP COLUMN off_seen_at;
