-- +goose Up

-- The virtual gateways that have been seen: addresses that several routers can have, one at a time, over
-- VRRP, HSRP or GLBP. No device has them, so without this nobody would know when there's a new one.
CREATE TABLE virtual_gateways (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL,
    protocol         text        NOT NULL CHECK (protocol IN ('vrrp', 'hsrp', 'glbp')),
    group_number     integer     NOT NULL,
    mac              macaddr     NOT NULL,
    -- Who saw it first: an eye, and where. That's one of its interfaces, or a router that it reads.
    eye_id           text        NOT NULL,
    segment          text        NOT NULL,
    -- Whether it was there from the start, so that nobody had to hear of it.
    baseline         boolean     NOT NULL,
    first_seen       timestamptz NOT NULL,
    last_seen        timestamptz NOT NULL,
    PRIMARY KEY (org_id, address_space_id, ip, protocol, group_number),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces
);
CREATE INDEX virtual_gateways_segment ON virtual_gateways (org_id, eye_id, segment, first_seen);
GRANT SELECT, INSERT, UPDATE, DELETE ON virtual_gateways TO panoptes_app;

-- +goose Down
DROP TABLE virtual_gateways;
