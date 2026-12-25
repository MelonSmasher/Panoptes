-- +goose Up

-- The networks where switches, routers and access points are managed, as an administrator has said with the password: in
-- these, gear that's found may be given one of these logins by one of these eyes. Nothing adds to it by itself. A range
-- that's added or widened later, a new eye or an exclusion that's gone isn't a part of it. See internal/enroll/mayuse.
CREATE TABLE management_networks (
    org_id                text        NOT NULL REFERENCES organizations,
    management_network_id text        NOT NULL CHECK (management_network_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    address_space_id      text        NOT NULL,
    cidr                  cidr        NOT NULL CHECK (family(cidr) = 4 AND masklen(cidr) >= 16),
    -- Hosts that are plugged into gear found there belong to this site.
    site_id               text        NOT NULL,
    -- Gear that only has SNMPv2c is read there without anybody saying so for each.
    v2c_by_itself         boolean     NOT NULL DEFAULT false,
    created_at            timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, management_network_id),
    CONSTRAINT management_networks_once UNIQUE (org_id, address_space_id, cidr),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces,
    FOREIGN KEY (org_id, site_id) REFERENCES sites
);

-- Its logins, in the order in which they're tried.
CREATE TABLE management_network_logins (
    org_id                text    NOT NULL,
    management_network_id text    NOT NULL,
    login_id              text    NOT NULL,
    place                 integer NOT NULL CHECK (place >= 0),
    PRIMARY KEY (org_id, management_network_id, login_id),
    UNIQUE (org_id, management_network_id, place),
    FOREIGN KEY (org_id, management_network_id) REFERENCES management_networks ON DELETE CASCADE,
    CONSTRAINT management_network_logins_login FOREIGN KEY (org_id, login_id) REFERENCES snmp_logins
);

-- The eyes that may read there.
CREATE TABLE management_network_eyes (
    org_id                text NOT NULL,
    management_network_id text NOT NULL,
    eye_id                text NOT NULL,
    PRIMARY KEY (org_id, management_network_id, eye_id),
    FOREIGN KEY (org_id, management_network_id) REFERENCES management_networks ON DELETE CASCADE,
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);
GRANT SELECT, INSERT, DELETE, UPDATE (address_space_id, cidr, site_id, v2c_by_itself) ON management_networks TO panoptes_app;
GRANT SELECT, INSERT, DELETE ON management_network_logins, management_network_eyes TO panoptes_app;

-- +goose Down
DROP TABLE management_network_eyes;
DROP TABLE management_network_logins;
DROP TABLE management_networks;
