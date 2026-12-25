-- +goose Up

SET LOCAL lock_timeout = '3s';

ALTER TABLE infrastructure_snmp
    -- Behind a router where nobody sees MAC addresses, the press is for whoever has the address. NULL: nobody has pressed for that,
    -- or it's over.
    ADD COLUMN pressed_address_at  timestamptz,
    -- Whether the eye that somebody pressed for was in the network of the device. Then it asks who has the address right before it
    -- sends the community string. Once the device is read from behind a router, whoever has the address gets it, and nobody has
    -- agreed to that: so it waits for another press.
    ADD COLUMN pressed_attached    boolean     NOT NULL DEFAULT false,
    -- When somebody last said that the login may go to whoever has the address: by a press, or by setting the device up.
    ADD COLUMN address_approved_at timestamptz NOT NULL DEFAULT now();
GRANT UPDATE (pressed_address_at, pressed_attached, address_approved_at) ON infrastructure_snmp TO panoptes_app;

-- The days, in UTC, on which a device that's read over SNMPv2c was asked and didn't answer. After seven of them since its last
-- answer, its address can be somebody else's, so the community string stops. A day on which nobody asked isn't here.
CREATE TABLE infrastructure_unanswered_days (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    day                      date        NOT NULL,
    at                       timestamptz NOT NULL, -- the last such try on that day
    PRIMARY KEY (org_id, infrastructure_device_id, day),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
);
GRANT SELECT, INSERT, UPDATE, DELETE ON infrastructure_unanswered_days TO panoptes_app;

-- +goose Down
DROP TABLE infrastructure_unanswered_days;
ALTER TABLE infrastructure_snmp DROP COLUMN pressed_address_at, DROP COLUMN pressed_attached, DROP COLUMN address_approved_at;
