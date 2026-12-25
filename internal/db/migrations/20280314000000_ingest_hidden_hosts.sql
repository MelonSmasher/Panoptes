-- What it takes to say more of an address than that nobody has answered there.

-- +goose Up

-- Since when a router has been reaching a host again and again, by its own word: readings with "reachable", at most 70
-- minutes apart, with the same MAC address. A complete sweep in between that the host didn't answer didn't get to it.
CREATE TABLE router_reached (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    context                  text        NOT NULL DEFAULT '',
    address_space_id         text        NOT NULL,
    ip                       inet        NOT NULL CHECK (family(ip) = 4 AND masklen(ip) = 32),
    mac                      macaddr     NOT NULL,
    first_at                 timestamptz NOT NULL,
    last_at                  timestamptz NOT NULL,
    PRIMARY KEY (org_id, infrastructure_device_id, context, address_space_id, ip),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE,
    CHECK (first_at <= last_at)
);

-- The last day, in UTC, on which a router reached a host before and after a complete sweep, and the eye got no answer from
-- it. So something keeps the two apart, and silence says less about all others there too.
CREATE TABLE hidden_hosts (
    org_id           text    NOT NULL,
    address_space_id text    NOT NULL,
    ip               inet    NOT NULL CHECK (family(ip) = 4 AND masklen(ip) = 32),
    eye_id           text    NOT NULL,
    mac              macaddr NOT NULL,
    hidden_on        date    NOT NULL,
    PRIMARY KEY (org_id, address_space_id, ip, eye_id),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);

-- The hours in which a router said of its entries whether it had just reached them. Not all can.
ALTER TABLE router_days ADD COLUMN told integer NOT NULL DEFAULT 0 CHECK (told & ~hours = 0);

-- Pre-upgrade rows recorded the hour a sweep began in range_days.named, not the hour it ended.
-- Clear those legacy qualification bits so looks-free only counts finish-hour sweeps ingested after the upgrade.
UPDATE range_days SET named = 0 WHERE named <> 0;

-- When routers and switches have started. A cache is empty after that, so it says nothing that an address isn't in it.
CREATE TABLE infrastructure_starts (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    started_at               timestamptz NOT NULL,
    PRIMARY KEY (org_id, infrastructure_device_id, started_at),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
);
INSERT INTO infrastructure_starts (org_id, infrastructure_device_id, started_at)
SELECT org_id, infrastructure_device_id, started_at FROM infrastructure_state WHERE started_at IS NOT NULL;

GRANT SELECT, INSERT, UPDATE, DELETE ON router_reached, hidden_hosts, infrastructure_starts TO panoptes_app;

-- What's known of a MAC address goes with its device when that's deleted. See the README.
-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        INSERT INTO device_stores (table_name, fate, place, condition, changes)
            SELECT x.name, 'goes', 0, s.condition, '' FROM device_stores s, (VALUES ('hidden_hosts'), ('router_reached')) x (name)
            WHERE s.table_name = 'interface_sightings' AND s.fate = 'goes' ON CONFLICT DO NOTHING;
    END IF;
END $do$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE infrastructure_starts;
ALTER TABLE router_days DROP COLUMN told;
DROP TABLE hidden_hosts;
DROP TABLE router_reached;
