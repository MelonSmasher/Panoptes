-- How many frames went wrong on each port, and how much power each gives. A switch is asked about once an hour.

-- +goose Up
SET LOCAL lock_timeout = '3s';

-- The counters of each port as they last were, and what it takes to tell somebody about a port that goes bad. The rules are in
-- internal/ingest/porthealth.
CREATE TABLE port_counters (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    port                     text        NOT NULL,
    in_errors                bigint      NOT NULL,
    out_errors               bigint      NOT NULL,
    damaged                  bigint, -- those of in_errors that arrived damaged. NULL: the switch doesn't say
    reset_at                 bigint, -- the uptime at which the switch last set them back, in hundredths of a second
    read_at                  timestamptz NOT NULL,
    started_at               timestamptz, -- when the switch had started then. NULL: it doesn't say
    judged_at                timestamptz NOT NULL,
    new_errors               bigint      NOT NULL DEFAULT 0, -- since judged_at
    new_damaged              bigint      NOT NULL DEFAULT 0,
    counted_since            timestamptz, -- since when they've been compared. NULL: there's nothing yet to compare them with
    -- Since when it has had next to none, and how many those were.
    clean_since              timestamptz NOT NULL,
    few                      bigint      NOT NULL DEFAULT 0,
    -- In how many readings in a row it has had many, since when, and how many.
    many                     integer     NOT NULL DEFAULT 0,
    many_since               timestamptz,
    many_errors              bigint      NOT NULL DEFAULT 0,
    many_damaged             bigint      NOT NULL DEFAULT 0,
    told                     boolean     NOT NULL DEFAULT false, -- somebody was
    PRIMARY KEY (org_id, infrastructure_device_id, port),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
) WITH (fillfactor = 80);

-- What came of them, for as long as history is kept: a row for each day on which a port had errors.
CREATE TABLE port_errors (
    org_id                   text   NOT NULL,
    infrastructure_device_id text   NOT NULL,
    port                     text   NOT NULL,
    day                      date   NOT NULL, -- in UTC
    errors                   bigint NOT NULL,
    damaged                  bigint NOT NULL, -- of those
    PRIMARY KEY (org_id, infrastructure_device_id, port, day),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
) WITH (fillfactor = 80);

-- What each port that can give power last said about it.
CREATE TABLE port_power (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    port                     text        NOT NULL,
    read_at                  timestamptz NOT NULL,
    unit                     bigint      NOT NULL DEFAULT 0, -- power_units.unit. 0: it doesn't say
    state                    text        NOT NULL DEFAULT '', -- as PowerPortState
    class                    smallint,
    milliwatts               integer, -- NULL: it doesn't say
    -- How often it has refused somebody power since the switch started, and when it said so.
    denied                   bigint,
    denied_at                timestamptz NOT NULL,
    started_at               timestamptz,
    refused                  integer     NOT NULL DEFAULT 0, -- in how many readings in a row it has
    refused_at               timestamptz, -- the last of those
    told                     boolean     NOT NULL DEFAULT false,
    PRIMARY KEY (org_id, infrastructure_device_id, port),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
) WITH (fillfactor = 80);

-- How much power each switch of a stack has to give, in watts.
CREATE TABLE power_units (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    unit                     bigint      NOT NULL, -- the switch's number for it
    read_at                  timestamptz NOT NULL,
    capacity                 bigint      NOT NULL,
    used                     bigint      NOT NULL,
    short                    integer     NOT NULL DEFAULT 0, -- in how many readings in a row nearly all of it was used
    short_at                 timestamptz, -- the last of those
    told                     boolean     NOT NULL DEFAULT false,
    PRIMARY KEY (org_id, infrastructure_device_id, unit),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
) WITH (fillfactor = 80);

GRANT SELECT, INSERT, UPDATE, DELETE ON port_counters, port_errors, port_power, power_units TO panoptes_app;

-- Whether it's asked at all.
ALTER TABLE infrastructure_snmp ADD COLUMN port_health boolean NOT NULL DEFAULT false;
GRANT UPDATE (port_health) ON infrastructure_snmp TO panoptes_app;

-- +goose Down
ALTER TABLE infrastructure_snmp DROP COLUMN port_health;
DROP TABLE power_units, port_power, port_errors, port_counters;
