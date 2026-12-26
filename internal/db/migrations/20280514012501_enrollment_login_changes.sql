-- +goose Up

SET LOCAL lock_timeout = '3s';

-- A login that several devices take is changed for one after the other. credentials has the new one, and until a device has
-- answered to that, its eye reads it with the one that worked last. The version before only knows credentials: it would have
-- a device that doesn't know the new one yet wait until it does, as it always has.
ALTER TABLE infrastructure_snmp
    -- What stands for the change in the eye's config and in its heartbeats. NULL: there's none, or the device has the new one.
    ADD COLUMN login_change_id    text,
    ADD COLUMN login_changed_at   timestamptz,
    -- The one that worked last, encrypted like credentials, and what decides where it may go. NULL during a change: nobody
    -- may use it any more.
    ADD COLUMN old_credentials    bytea,
    ADD COLUMN old_version        text,
    ADD COLUMN old_priv_protocol  text,
    -- Why the eye's newest config is without the new one, as withheld is for the one that the device is read with. NULL: that
    -- config says nothing about a new one.
    ADD COLUMN next_withheld      text;
GRANT UPDATE (login_change_id, login_changed_at, old_credentials, old_version, old_priv_protocol, next_withheld) ON infrastructure_snmp TO panoptes_app;

-- +goose Down
ALTER TABLE infrastructure_snmp DROP COLUMN login_change_id, DROP COLUMN login_changed_at, DROP COLUMN old_credentials, DROP COLUMN old_version, DROP COLUMN old_priv_protocol, DROP COLUMN next_withheld;
