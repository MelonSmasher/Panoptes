-- +goose Up
SET LOCAL lock_timeout = '3s';

-- Since when and until when each MAC address was connected, by the switches' forwarding tables. Those go back two days only, and
-- a location stays when the host has left, so nobody could say when it was there. Package connected writes this once an hour, and has the rules.
-- Where it was at any of these times is in locations and location_history, and who had signed in is in signin_days.
CREATE TABLE connections (
    org_id     text        NOT NULL,
    mac        macaddr     NOT NULL,
    from_at    timestamptz NOT NULL,
    -- When the device was heard for the last time, by when this was written. Whatever is about a person goes by this.
    heard_until timestamptz NOT NULL,
    -- Until when it was plugged in: the port can keep its link when a device is silent, and when a laptop leaves its dock. NULL: it still
    -- is, or was the last time that somebody looked.
    until_at   timestamptz,
    -- Nobody read the switch then, so it can have been there before, or have stayed.
    or_earlier boolean     NOT NULL,
    or_later   boolean     NOT NULL,
    PRIMARY KEY (org_id, mac, from_at),
    CHECK (heard_until >= from_at AND until_at >= heard_until),
    CHECK (until_at IS NOT NULL OR NOT or_later)
) WITH (fillfactor = 85, autovacuum_vacuum_scale_factor = 0.02); -- those that aren't over change every hour, and they're few among a year of others
-- For those that aren't over, and for deleting the old ones. An address has one time at a time, so its last ones are found by when they began.
CREATE INDEX connections_until ON connections (org_id, until_at);
GRANT SELECT, INSERT, UPDATE, DELETE ON connections TO panoptes_app;
-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
            ('connections', 'goes', 0, $q$t.mac IN (SELECT mac FROM alone)$q$, $q$$q$) ON CONFLICT DO NOTHING;
    END IF;
END $do$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL lock_timeout = '3s';
DELETE FROM device_stores WHERE table_name = 'connections';
DROP TABLE connections;
