-- +goose Up

-- Named read-only SNMP logins for individual devices (printers, UPSes, storage).
-- Kept separate from snmp_logins (switches/routers) with a separate encryption key purpose and picker.
CREATE TABLE single_snmp_logins (
    org_id        text        NOT NULL REFERENCES organizations,
    login_id      text        NOT NULL CHECK (login_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    name          text        NOT NULL CHECK (name <> ''),
    credentials   bytea       NOT NULL,
    version       text        NOT NULL CHECK (version IN ('v2c', 'v3')),
    username      text        NOT NULL DEFAULT '',
    auth_protocol text        NOT NULL DEFAULT '',
    priv_protocol text        NOT NULL DEFAULT '',
    revision      integer     NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at    timestamptz NOT NULL DEFAULT now(),
    entered_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, login_id),
    CONSTRAINT single_snmp_logins_one_per_name UNIQUE (org_id, name),
    CHECK ((version = 'v3') = (username <> ''))
);
GRANT SELECT, INSERT, DELETE, UPDATE (name, credentials, version, username, auth_protocol, priv_protocol, revision, entered_at)
    ON single_snmp_logins TO panoptes_app;

-- Track what was last told to the eye for each single-device approval so Finisher.lookAgain
-- re-publishes configs when contention, key availability, or Only constraints change.
ALTER TABLE single_approvals
    ADD COLUMN withheld           text        NOT NULL DEFAULT '',
    ADD COLUMN told_engine        bytea,
    ADD COLUMN told_mac           macaddr,
    ADD COLUMN check_mac          boolean     NOT NULL DEFAULT false,
    ADD COLUMN auth_refused_since timestamptz,
    ADD COLUMN auth_refusal_count integer     NOT NULL DEFAULT 0,
    ADD COLUMN unread_told        boolean     NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE single_approvals
    DROP COLUMN unread_told,
    DROP COLUMN auth_refusal_count,
    DROP COLUMN auth_refused_since,
    DROP COLUMN check_mac,
    DROP COLUMN told_mac,
    DROP COLUMN told_engine,
    DROP COLUMN withheld;
DROP TABLE single_snmp_logins;
