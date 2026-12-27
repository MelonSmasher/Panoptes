-- +goose Up

-- told_possible: people were told that attackers use it and that the device may have it. That's apart from told_kev, or they'd never hear of
-- it once it's sure.
SET LOCAL lock_timeout = '3s';
ALTER TABLE vuln_device_cves ADD COLUMN told_possible boolean NOT NULL DEFAULT false;

-- +goose Down
SET LOCAL lock_timeout = '3s';
ALTER TABLE vuln_device_cves DROP COLUMN told_possible;
