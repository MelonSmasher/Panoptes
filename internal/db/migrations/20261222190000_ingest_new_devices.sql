-- +goose Up

-- DHCP messages of clients that have only asked for an address so far, so nothing says that
-- there's a device. They wait here until the client is heard in some other way, or still asks a
-- while later.
CREATE TABLE dhcp_askers (
    org_id           text        NOT NULL,
    mac              macaddr     NOT NULL,
    observed_at      timestamptz NOT NULL,
    eye_id           text        NOT NULL,
    interface        text        NOT NULL,
    address_space_id text        NOT NULL,
    site_id          text        NOT NULL, -- the eye's, from the message's subject
    received_at      timestamptz NOT NULL,
    baseline         boolean     NOT NULL,
    source_mac       macaddr     NOT NULL,
    source_ip        inet,
    event            bytea       NOT NULL, -- a panoptes.envelope.v1.DhcpEvent
    PRIMARY KEY (org_id, mac, observed_at, eye_id, interface),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);
CREATE INDEX dhcp_askers_place ON dhcp_askers (org_id, eye_id, interface);
CREATE INDEX dhcp_askers_age ON dhcp_askers (org_id, received_at);
GRANT SELECT, INSERT, UPDATE, DELETE ON dhcp_askers TO panoptes_app;

-- How many new devices, and new addresses outside of every range, each place has room for. It
-- fills up again over time.
CREATE TABLE newcomer_budgets (
    org_id           text             NOT NULL REFERENCES organizations,
    -- interface: an interface of an eye. switch: a polled device, for what's in its tables.
    kind             text             NOT NULL CHECK (kind IN ('interface', 'switch')),
    eye_id           text             NOT NULL DEFAULT '', -- empty for a switch
    target           text             NOT NULL,
    devices          double precision NOT NULL,
    addresses        double precision NOT NULL,
    capacity         integer          NOT NULL, -- of devices
    filled_at        timestamptz      NOT NULL,
    -- What there was no room for: how much since it began, and when.
    refused          bigint           NOT NULL DEFAULT 0,
    refusing_since   timestamptz,
    last_refused_at  timestamptz,
    PRIMARY KEY (org_id, kind, eye_id, target),
    CHECK ((refusing_since IS NULL) = (last_refused_at IS NULL))
);
GRANT SELECT, INSERT, UPDATE, DELETE ON newcomer_budgets TO panoptes_app;

-- +goose Down
DROP TABLE newcomer_budgets;
DROP TABLE dhcp_askers;
