-- +goose Up

-- The default gateways that eyes name in their heartbeats: the address, and who has it. internal/api/gateways.go
-- writes this, and says who counts as the gateway. It's only what an eye says about its own network, so it's a sign for
-- what kind of device something is, and never one for who it is: nothing is merged, moved or bound by it.
CREATE TABLE eye_gateways (
    org_id     text        NOT NULL,
    eye_id     text        NOT NULL,
    interface  text        NOT NULL,
    ip         inet        NOT NULL,
    -- Who counts as the gateway. NULL: nobody has been there for long enough yet.
    mac        macaddr,
    -- Who the eye names now, if that's somebody else, and since when it has done so without a break. It can be a new
    -- router, or somebody who has taken over the address.
    next_mac   macaddr,
    next_since timestamptz,
    -- When the eye last named somebody at this address. It isn't written each time, so it can be some minutes behind.
    said_at    timestamptz NOT NULL,
    -- The device that mac is, if it's been seen at the address in one of the eye's ranges.
    device_id  text,
    PRIMARY KEY (org_id, eye_id, interface, ip),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes,
    FOREIGN KEY (org_id, device_id) REFERENCES devices,
    CHECK ((next_mac IS NULL) = (next_since IS NULL)),
    CHECK (device_id IS NULL OR mac IS NOT NULL)
);
CREATE INDEX eye_gateways_device ON eye_gateways (org_id, device_id) WHERE device_id IS NOT NULL;
GRANT SELECT, INSERT, UPDATE, DELETE ON eye_gateways TO panoptes_app;

-- +goose Down
DROP TABLE eye_gateways;
