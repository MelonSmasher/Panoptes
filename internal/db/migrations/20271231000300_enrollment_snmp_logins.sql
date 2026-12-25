-- +goose Up

-- What several switches are read with, under one name. Changing it once changes it for all of them.
CREATE TABLE snmp_logins (
    org_id        text        NOT NULL REFERENCES organizations,
    login_id      text        NOT NULL CHECK (login_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    name          text        NOT NULL CHECK (name <> ''),
    -- The same as in infrastructure_snmp: a panoptes.enroll.v1.SnmpCredentials, encrypted for this row, and
    -- what may be shown of it.
    credentials   bytea       NOT NULL,
    version       text        NOT NULL CHECK (version IN ('v2c', 'v3')),
    username      text        NOT NULL DEFAULT '',
    auth_protocol text        NOT NULL DEFAULT '',
    priv_protocol text        NOT NULL DEFAULT '',
    -- Goes up by one whenever somebody enters other secrets or protocols, so that it can be told which ones a
    -- device has taken or refused. entered_at is when that was.
    revision      integer     NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at    timestamptz NOT NULL DEFAULT now(),
    entered_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, login_id),
    CONSTRAINT snmp_logins_one_per_name UNIQUE (org_id, name),
    CHECK ((version = 'v3') = (username <> ''))
);
GRANT SELECT, INSERT, DELETE, UPDATE (name, credentials, version, username, auth_protocol, priv_protocol, revision, entered_at)
    ON snmp_logins TO panoptes_app;

-- A device that takes a login still has its own copy in credentials, encrypted for the device. So whoever
-- writes an eye's config needn't know about logins, and neither does the version before.
ALTER TABLE infrastructure_snmp
    ADD COLUMN login_id   text,
    -- What credentials was when it was copied from the login. If it's something else now, somebody has entered
    -- the device's own since, with a version that didn't know about logins, and those count.
    ADD COLUMN login_copy bytea,
    ADD CONSTRAINT infrastructure_snmp_login FOREIGN KEY (org_id, login_id) REFERENCES snmp_logins,
    ADD CONSTRAINT infrastructure_snmp_login_copied CHECK ((login_id IS NULL) = (login_copy IS NULL));
GRANT UPDATE (login_id, login_copy) ON infrastructure_snmp TO panoptes_app;
CREATE INDEX infrastructure_snmp_by_login ON infrastructure_snmp (org_id, login_id) WHERE login_id IS NOT NULL;

-- +goose Down
DROP INDEX infrastructure_snmp_by_login;
ALTER TABLE infrastructure_snmp DROP COLUMN login_copy, DROP COLUMN login_id;
DROP TABLE snmp_logins;
