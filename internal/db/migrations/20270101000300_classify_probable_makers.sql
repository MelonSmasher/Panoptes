-- +goose Up

-- Who probably made a device, for its addresses that aren't registered to anybody. Many routers and access points use
-- a block of their maker's with the bit for locally administered addresses set. device_macs.vendor stays empty for
-- those: it only has what's certain. internal/classify/devices writes this, and says what else has to fit.
CREATE TABLE probable_makers (
    org_id    text    NOT NULL,
    -- Whoever reads this has to look whether the address is still this device's.
    device_id text    NOT NULL,
    mac       macaddr NOT NULL,
    maker     text    NOT NULL CHECK (maker <> ''),
    -- The evidence besides the address, such as: upnp.manufacturer "Ubiquiti Networks".
    because   text    NOT NULL CHECK (because <> ''),
    PRIMARY KEY (org_id, device_id, mac),
    FOREIGN KEY (org_id, device_id) REFERENCES devices
);
GRANT SELECT, INSERT, UPDATE, DELETE ON probable_makers TO panoptes_app;

-- +goose Down
DROP TABLE probable_makers;
