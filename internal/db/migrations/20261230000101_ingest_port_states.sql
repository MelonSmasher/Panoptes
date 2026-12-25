-- Since when a switch's ports are up or down, in which duplex mode they run, and what it's made of.

-- +goose Up

-- What's known of each port where a cable goes in, whether or not the switch lists it right now: a
-- switch of a stack is gone for some minutes when it restarts.
CREATE TABLE port_states (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    port                     text        NOT NULL,
    status                   text        NOT NULL, -- as in infrastructure_interfaces.oper_status
    link                     text        NOT NULL CHECK (link IN ('up', 'down')),
    -- It came into that state after the first, and by the second. If the first is NULL, it has been in
    -- it at least since the second.
    link_after               timestamptz,
    link_by                  timestamptz NOT NULL,
    -- Why link_after is NULL. start: it was in that state when the switch started, or when the part of
    -- it did that answers SNMP. first: it was in it when it was first read. '': anything else.
    link_basis               text        NOT NULL CHECK (link_basis IN ('', 'start', 'first')),
    -- What the switch says about when the port has changed, if link_after and link_by go by that.
    last_change              bigint,
    -- false: somebody has switched the port off. NULL: the switch doesn't say.
    enabled                  boolean,
    enabled_after            timestamptz,
    enabled_by               timestamptz,
    first_read               timestamptz NOT NULL,
    -- The last reading that had the port, if it isn't there now.
    missing_since            timestamptz,
    PRIMARY KEY (org_id, infrastructure_device_id, port),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE,
    CHECK (link_after <= link_by),
    CHECK ((enabled IS NULL) = (enabled_by IS NULL))
) WITH (fillfactor = 80);

-- Each change of a port's state, for as long as history is kept. A desk's port changes a few times a
-- day, and a row for each change would be mostly its key and its header. So there's one for a month,
-- with lists that belong together: the nth element of each is about the nth change.
CREATE TABLE port_changes (
    org_id                   text       NOT NULL,
    infrastructure_device_id text       NOT NULL,
    port                     text       NOT NULL,
    month                    date       NOT NULL, -- its first day, in UTC
    -- By when it had changed, in seconds since the month began, and for how long before that nobody
    -- knows whether it had already.
    at                       integer[]  NOT NULL,
    unsure                   integer[]  NOT NULL,
    -- 1: something was connected. 2: it was taken away; after another 2, it was there for a moment in
    -- between. 3 and 4: somebody has switched the port on, or off.
    what                     smallint[] NOT NULL,
    -- How many more there were that month. A port that comes and goes all the time doesn't need them all.
    left_out                 integer    NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id, infrastructure_device_id, port, month),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE,
    CHECK (cardinality(at) = cardinality(unsure) AND cardinality(at) = cardinality(what))
) WITH (fillfactor = 70);

-- What a switch is made of, as it says itself: the chassis of each switch of a stack, and the modules
-- in them.
CREATE TABLE infrastructure_units (
    org_id                   text    NOT NULL,
    infrastructure_device_id text    NOT NULL,
    unit                     bigint  NOT NULL, -- the switch's number for it
    class                    text    NOT NULL CHECK (class IN ('stack', 'chassis', 'module')),
    contained_in             bigint, -- another unit
    name                     text    NOT NULL DEFAULT '',
    description              text    NOT NULL DEFAULT '',
    model                    text    NOT NULL DEFAULT '',
    serial_number            text    NOT NULL DEFAULT '',
    software_version         text    NOT NULL DEFAULT '',
    firmware_version         text    NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, infrastructure_device_id, unit),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
);

-- '' is for a switch that doesn't say, and unknown for a port that it doesn't know it of, such as one
-- that's down.
ALTER TABLE infrastructure_interfaces ADD COLUMN duplex text NOT NULL DEFAULT '' CHECK (duplex IN ('', 'unknown', 'half', 'full'));

ALTER TABLE infrastructure_state
    -- When the switch started, or the part of it that answers SNMP. NULL: it doesn't say.
    ADD COLUMN started_at        timestamptz,
    -- What it says about when its ports have changed isn't true.
    ADD COLUMN last_change_wrong boolean NOT NULL DEFAULT false,
    -- When it last said what it's made of. It's asked about once a day.
    ADD COLUMN units_at          timestamptz;

GRANT SELECT, INSERT, UPDATE, DELETE ON port_states, port_changes, infrastructure_units TO panoptes_app;

-- +goose Down
ALTER TABLE infrastructure_state DROP COLUMN started_at, DROP COLUMN last_change_wrong, DROP COLUMN units_at;
ALTER TABLE infrastructure_interfaces DROP COLUMN duplex;
DROP TABLE infrastructure_units;
DROP TABLE port_changes;
DROP TABLE port_states;
