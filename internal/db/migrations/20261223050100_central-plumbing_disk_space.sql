-- +goose Up

-- How much room there was on the disks that Panoptes keeps its data on, about once an hour. The role
-- disk works out from these when one will be full. They're about the whole installation, and not
-- about an organization.
CREATE TABLE disk_samples (
    -- The first of what's on the disk, such as database.
    disk        text        NOT NULL,
    measured_at timestamptz NOT NULL,
    -- All that's on it: database, messages, search or pictures.
    holds       text[]      NOT NULL,
    total_bytes bigint      NOT NULL CHECK (total_bytes > 0),
    free_bytes  bigint      NOT NULL CHECK (free_bytes >= 0),
    -- How large each part of Panoptes on it was, as far as that's known: {"history": 123}.
    parts       jsonb       NOT NULL DEFAULT '{}',
    PRIMARY KEY (disk, measured_at)
);

-- What people have been told about a disk: 1 for a notice, 2 for an urgent alert. There's no row
-- while there's enough room.
CREATE TABLE disk_alarms (
    disk    text        PRIMARY KEY,
    told    integer     NOT NULL CHECK (told IN (1, 2)),
    told_at timestamptz NOT NULL
);

GRANT SELECT, INSERT, DELETE ON disk_samples TO panoptes_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON disk_alarms TO panoptes_app;

-- +goose Down
DROP TABLE disk_alarms;
DROP TABLE disk_samples;
