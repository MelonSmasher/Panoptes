-- +goose Up

-- What workers find out by connecting to devices, and when they look. internal/results writes
-- all of this, except that ingest asks for a look by adding to enrichment_schedule.

-- When a device gets looked at next, in one address space.
CREATE TABLE enrichment_schedule (
    org_id           text        NOT NULL,
    device_id        text        NOT NULL,
    address_space_id text        NOT NULL,
    due_at           timestamptz NOT NULL,
    -- Why, as in panoptes.enrich.v1.JobReason: new_device, address_changed, scheduled, requested.
    reason           text        NOT NULL,
    -- When someone last asked for it. If that was after the current job was issued, there will be
    -- another one.
    asked_at         timestamptz,
    -- The newest job, and how it went.
    job_id           text,
    issued_at        timestamptz,
    finished_at      timestamptz,
    outcome          text,
    PRIMARY KEY (org_id, device_id, address_space_id),
    FOREIGN KEY (org_id, device_id) REFERENCES devices,
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces ON DELETE CASCADE
);
CREATE INDEX enrichment_schedule_due ON enrichment_schedule (org_id, address_space_id, due_at);

-- What someone has chosen for one device, instead of what's usual.
CREATE TABLE enrichment_settings (
    org_id    text    NOT NULL,
    device_id text    NOT NULL,
    -- Leave it alone.
    off       boolean NOT NULL DEFAULT false,
    -- NULL: as often as every other device.
    every     interval CHECK (every >= interval '1 hour'),
    profile   text    NOT NULL DEFAULT 'default' CHECK (profile IN ('default', 'full')),
    PRIMARY KEY (org_id, device_id),
    FOREIGN KEY (org_id, device_id) REFERENCES devices
);

-- The jobs of the last days. A result counts only if its job is in here, and only for what the
-- job asked.
CREATE TABLE enrichment_jobs (
    org_id           text        NOT NULL,
    job_id           text        NOT NULL,
    device_id        text        NOT NULL,
    address_space_id text        NOT NULL,
    issued_at        timestamptz NOT NULL,
    start_before     timestamptz NOT NULL,
    -- The panoptes.enrich.v1.Job as it was sent, without its exclusions.
    job              bytea       NOT NULL,
    -- NULL until the last result is there.
    finished_at      timestamptz,
    outcome          text,
    worker_id        text,
    PRIMARY KEY (org_id, job_id),
    CHECK ((finished_at IS NULL) = (outcome IS NULL))
);
CREATE INDEX enrichment_jobs_waiting ON enrichment_jobs (org_id, address_space_id, start_before) WHERE finished_at IS NULL;
CREATE INDEX enrichment_jobs_issued ON enrichment_jobs (issued_at);

-- Which addresses have been looked at. What the first complete look at an address finds is no
-- news: it's just what is there.
CREATE TABLE enriched_addresses (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL,
    -- The binding's generation. Another one starts over.
    generation       bigint      NOT NULL,
    -- When the newest job was issued that anything has been heard of. Results of older ones don't
    -- count any more: they'd bring back ports that have been closed since.
    job_issued_at    timestamptz NOT NULL,
    -- When the first complete look ended. NULL: there hasn't been one.
    first_looked_at  timestamptz,
    looked_at        timestamptz NOT NULL,
    -- When it last answered anything.
    responded_at     timestamptz,
    PRIMARY KEY (org_id, address_space_id, ip),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces ON DELETE CASCADE
);

-- The open ports, and what's behind them. A row belongs to whoever's binding has the address and
-- the generation, so it stays with a device that's merged, and never passes to the next holder of
-- the address. Passive services are in a table of their own, and neither changes the other.
CREATE TABLE active_services (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL,
    transport        text        NOT NULL CHECK (transport IN ('tcp', 'udp')),
    port             integer     NOT NULL CHECK (port BETWEEN 1 AND 65535),
    generation       bigint      NOT NULL,
    -- Whose it was when it was last seen.
    device_id        text        NOT NULL,
    protocol         text        NOT NULL DEFAULT '',
    product          text        NOT NULL DEFAULT '',
    version          text        NOT NULL DEFAULT '',
    cpes             text[]      NOT NULL DEFAULT '{}',
    os               text        NOT NULL DEFAULT '',
    -- The banner, and its MurmurHash3 as Shodan has it. NULL: there's no banner.
    data             text        NOT NULL DEFAULT '',
    hash             integer,
    -- Whether it answers without a login. '': not known.
    access           text        NOT NULL DEFAULT '' CHECK (access IN ('', 'open', 'login')),
    -- The panoptes.enrich.v1.Service, for everything else.
    service          bytea       NOT NULL,
    cert_not_after   timestamptz,
    cert_expired     boolean     NOT NULL DEFAULT false,
    worker_id        text        NOT NULL,
    -- When the port was first found open, and since when it has been the way it is.
    first_seen       timestamptz NOT NULL,
    since            timestamptz NOT NULL,
    last_seen        timestamptz NOT NULL,
    PRIMARY KEY (org_id, address_space_id, ip, transport, port),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces ON DELETE CASCADE,
    FOREIGN KEY (org_id, device_id) REFERENCES devices,
    CHECK (masklen(ip) = CASE family(ip) WHEN 4 THEN 32 ELSE 128 END),
    CHECK (last_seen >= first_seen AND since >= first_seen)
);
CREATE INDEX active_services_device ON active_services (org_id, device_id);
CREATE INDEX active_services_cert ON active_services (cert_not_after) WHERE NOT cert_expired AND cert_not_after IS NOT NULL;

-- What was there before: services that ended, and what they were before they changed.
CREATE TABLE active_service_history (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL,
    transport        text        NOT NULL,
    port             integer     NOT NULL,
    device_id        text        NOT NULL,
    protocol         text        NOT NULL,
    product          text        NOT NULL,
    version          text        NOT NULL,
    data             text        NOT NULL,
    service          bytea       NOT NULL,
    worker_id        text        NOT NULL,
    since            timestamptz NOT NULL,
    last_seen        timestamptz NOT NULL,
    ended_at         timestamptz NOT NULL,
    -- closed: the host said so. changed: something else is on the port, or another version of it.
    -- moved: the address isn't that device's any more.
    end_reason       text        NOT NULL CHECK (end_reason IN ('closed', 'changed', 'moved')),
    PRIMARY KEY (org_id, address_space_id, ip, transport, port, ended_at)
) PARTITION BY RANGE (ended_at);
CREATE INDEX active_service_history_device ON active_service_history (org_id, device_id, ended_at);
CREATE TABLE active_service_history_default PARTITION OF active_service_history DEFAULT;

GRANT SELECT, INSERT, UPDATE, DELETE ON enrichment_schedule, enrichment_settings, enrichment_jobs, enriched_addresses, active_services TO panoptes_app;
GRANT SELECT, INSERT ON active_service_history TO panoptes_app;

-- +goose Down
DROP TABLE active_service_history;
DROP TABLE active_services;
DROP TABLE enriched_addresses;
DROP TABLE enrichment_jobs;
DROP TABLE enrichment_settings;
DROP TABLE enrichment_schedule;
