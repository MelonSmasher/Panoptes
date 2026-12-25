-- +goose Up

-- What people have said about addresses that nobody has.

-- Somebody wants to use these addresses. No DHCP server hears of it.
CREATE TABLE address_reservations (
    org_id           text        NOT NULL,
    reservation_id   text        NOT NULL,
    address_space_id text        NOT NULL,
    first            inet        NOT NULL CHECK (family(first) = 4 AND masklen(first) = 32),
    last             inet        NOT NULL CHECK (family(last) = 4 AND masklen(last) = 32),
    -- What for, in somebody's words.
    purpose          text        NOT NULL CHECK (char_length(purpose) BETWEEN 1 AND 200),
    reserved_by      text        NOT NULL,
    reserved_at      timestamptz NOT NULL,
    PRIMARY KEY (org_id, reservation_id),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces ON DELETE CASCADE,
    FOREIGN KEY (org_id, reserved_by) REFERENCES users,
    CHECK (first <= last)
);
CREATE INDEX address_reservations_space ON address_reservations (org_id, address_space_id, first);

-- Which part of a network DHCP gives out. It goes by the network: one that's made larger has no answer yet. Stretch n is
-- from firsts[n] to lasts[n]. There are none if somebody has said that there's no DHCP there.
CREATE TABLE dhcp_parts (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    cidr             cidr        NOT NULL CHECK (family(cidr) = 4),
    firsts           inet[]      NOT NULL,
    lasts            inet[]      NOT NULL,
    said_by          text        NOT NULL,
    said_at          timestamptz NOT NULL,
    PRIMARY KEY (org_id, address_space_id, cidr),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces ON DELETE CASCADE,
    FOREIGN KEY (org_id, said_by) REFERENCES users,
    CHECK (cardinality(firsts) = cardinality(lasts))
);

-- Whoever had the address last is gone for good, somebody has said. It holds until a device is seen there again.
CREATE TABLE addresses_let_go (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL CHECK (family(ip) = 4 AND masklen(ip) = 32),
    let_go_by        text        NOT NULL,
    let_go_at        timestamptz NOT NULL,
    PRIMARY KEY (org_id, address_space_id, ip),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces ON DELETE CASCADE,
    FOREIGN KEY (org_id, let_go_by) REFERENCES users
);

GRANT SELECT, INSERT, UPDATE, DELETE ON address_reservations, dhcp_parts, addresses_let_go TO panoptes_app;

-- +goose Down
DROP TABLE addresses_let_go;
DROP TABLE dhcp_parts;
DROP TABLE address_reservations;
