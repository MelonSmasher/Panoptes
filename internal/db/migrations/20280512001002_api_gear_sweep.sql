-- +goose Up
SET LOCAL lock_timeout = '3s';

-- Only a complete ARP or IP sweep with local respondents can be the
-- last check. Engine discovery alone may help count days, never this.
ALTER TABLE infrastructure_contact ADD COLUMN swept_at timestamptz,
    ADD COLUMN sweep_range_id text, ADD COLUMN sweep_eye_id text,
    ADD COLUMN sweep_version bigint, ADD COLUMN sweep_answered boolean,
    ADD COLUMN sweep_discarded boolean, ADD COLUMN sweep_since timestamptz, ADD COLUMN timeout_version bigint;

-- Probe -1 is ARP, 0 is ICMP and positive numbers are TCP ports.
-- The latest answer may be long after the device stopped taking a login.
-- Keep a separate answer from when we still knew which device was there.
CREATE TABLE infrastructure_sweep_replies (
    org_id text NOT NULL,
    infrastructure_device_id text NOT NULL,
    eye_id text NOT NULL,
    probe integer NOT NULL CHECK (probe BETWEEN -1 AND 65535),
    latest timestamptz NOT NULL,
    while_read timestamptz,
    PRIMARY KEY (org_id,infrastructure_device_id,eye_id,probe),
    FOREIGN KEY (org_id,infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE,
    FOREIGN KEY (org_id,eye_id) REFERENCES eyes ON DELETE CASCADE
) WITH (fillfactor=70);
GRANT SELECT, INSERT, UPDATE, DELETE ON infrastructure_sweep_replies TO panoptes_app;

-- +goose Down
DROP TABLE infrastructure_sweep_replies;
ALTER TABLE infrastructure_contact DROP COLUMN swept_at, DROP COLUMN sweep_range_id,
    DROP COLUMN sweep_eye_id, DROP COLUMN sweep_version, DROP COLUMN sweep_answered,
    DROP COLUMN sweep_discarded, DROP COLUMN sweep_since, DROP COLUMN timeout_version;
