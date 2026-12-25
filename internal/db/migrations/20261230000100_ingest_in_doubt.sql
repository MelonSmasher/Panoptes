-- +goose Up

-- The addresses at which one eye sees another device than the one that has it, the newest for each.
-- It holds for as long as the device has the address.
CREATE TABLE address_disputes (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL,
    -- Who has the address, and who was seen there too. NULL: a virtual gateway has it, and the other eye
    -- says that nobody is there.
    device_id        text,
    other_device_id  text,
    -- Who sees the one, and who the other. A polled device's word is put down to the eye that reads it.
    eye_id           text        NOT NULL,
    other_eye_id     text        NOT NULL,
    started_at       timestamptz NOT NULL,
    PRIMARY KEY (org_id, address_space_id, ip),
    FOREIGN KEY (org_id, device_id) REFERENCES devices,
    FOREIGN KEY (org_id, other_device_id) REFERENCES devices,
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes,
    FOREIGN KEY (org_id, other_eye_id) REFERENCES eyes
);
CREATE INDEX address_disputes_device ON address_disputes (org_id, device_id);
CREATE INDEX address_disputes_other ON address_disputes (org_id, other_device_id) WHERE other_device_id IS NOT NULL;

-- Which eyes contradict each other, so that people are told once for each two of them.
CREATE TABLE eye_disagreements (
    org_id           text        NOT NULL,
    -- In order.
    eye_id           text        NOT NULL,
    other_eye_id     text        NOT NULL,
    since            timestamptz NOT NULL,
    -- When something new came up between them.
    last_at          timestamptz NOT NULL,
    addresses        integer     NOT NULL,
    names            integer     NOT NULL,
    -- One of the addresses, and the devices there. The first one has it.
    address_space_id text,
    ip               inet,
    device_ids       text[]      NOT NULL,
    told_at          timestamptz,
    PRIMARY KEY (org_id, eye_id, other_eye_id),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes,
    FOREIGN KEY (org_id, other_eye_id) REFERENCES eyes,
    CHECK (eye_id COLLATE "C" < other_eye_id COLLATE "C")
);

-- The MAC addresses of other devices that a polled one lists as its interfaces', so that people are
-- told once for each.
CREATE TABLE infrastructure_claims (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    mac                      macaddr     NOT NULL,
    first_at                 timestamptz NOT NULL,
    told_at                  timestamptz,
    PRIMARY KEY (org_id, infrastructure_device_id, mac),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
);
GRANT SELECT, INSERT, UPDATE, DELETE ON address_disputes, eye_disagreements, infrastructure_claims TO panoptes_app;

-- +goose Down
DROP TABLE infrastructure_claims;
DROP TABLE eye_disagreements;
DROP TABLE address_disputes;
