-- +goose Up

-- Somebody has said that all devices in a network can reach each other, so none is kept from an eye there. It goes by the
-- network, as DHCP's part does, and holds for 90 days.
CREATE TABLE all_reachable (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    cidr             cidr        NOT NULL CHECK (family(cidr) = 4),
    said_by          text        NOT NULL,
    said_at          timestamptz NOT NULL,
    PRIMARY KEY (org_id, address_space_id, cidr),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces ON DELETE CASCADE,
    FOREIGN KEY (org_id, said_by) REFERENCES users
);
GRANT SELECT, INSERT, UPDATE, DELETE ON all_reachable TO panoptes_app;

-- +goose Down
DROP TABLE all_reachable;
