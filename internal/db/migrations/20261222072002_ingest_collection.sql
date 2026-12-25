-- +goose Up

-- What the eyes looked at, and how that went. The absence rules need it to tell "gone" from
-- "not looked at", and the pages about eyes and ranges show it.

-- The parts of snapshots that haven't arrived in full. A snapshot counts for nothing until
-- its last chunk is there, and then its chunks go away.
CREATE TABLE snapshot_chunks (
    org_id         text        NOT NULL,
    eye_id         text        NOT NULL,
    snapshot_id    text        NOT NULL,
    chunk_index    integer     NOT NULL CHECK (chunk_index >= 0),
    chunk_count    integer     NOT NULL CHECK (chunk_count > chunk_index),
    config_version bigint      NOT NULL, -- 0: the eye didn't say
    received_at    timestamptz NOT NULL, -- by the message bus
    chunk          bytea       NOT NULL, -- a panoptes.envelope.v1.SnapshotChunk
    PRIMARY KEY (org_id, eye_id, snapshot_id, chunk_index),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);
CREATE INDEX snapshot_chunks_age ON snapshot_chunks (org_id, received_at);

-- Every collection run whose snapshot arrived in full.
CREATE TABLE collection_runs (
    org_id           text        NOT NULL,
    eye_id           text        NOT NULL,
    snapshot_id      text        NOT NULL,
    -- By the eye's clock, as it said. The clock may be wrong: clock_ahead says by how much it
    -- was ahead of the message bus, if that was more than the tolerance.
    started_at       timestamptz NOT NULL,
    completed_at     timestamptz NOT NULL,
    clock_ahead      interval,
    received_at      timestamptz NOT NULL,
    method           text        NOT NULL, -- such as arp_sweep
    target_kind      text        NOT NULL CHECK (target_kind IN ('range', 'interface', 'device')),
    -- The range's ID, the interface's name on the eye's host, or the polled device's ID.
    target           text        NOT NULL,
    address_space_id text,
    cidr             cidr,
    config_version   bigint      NOT NULL,
    -- Whether it covered all of its target. Only then do the rows that aren't there mean
    -- something.
    complete         boolean     NOT NULL,
    -- [{"code": "path", "message": "…", "subject": "…"}], the reason for being incomplete first
    errors           jsonb       NOT NULL DEFAULT '[]',
    rows             integer     NOT NULL,

    -- What the absence rules need to know. counted_from and counted_until are the times above,
    -- held to the message bus's.
    counted_from      timestamptz NOT NULL,
    counted_until     timestamptz NOT NULL,
    skipped           cidr[]      NOT NULL DEFAULT '{}',
    -- For arp_refresh: the pairs that didn't answer, [{"ip": "…", "mac": "…"}]
    silent            jsonb       NOT NULL DEFAULT '[]',
    -- For ip_sweep: what it tried after ICMP, and whether something answered for everyone.
    tcp_ports         integer[]   NOT NULL DEFAULT '{}',
    blanket_responder boolean     NOT NULL DEFAULT false,
    PRIMARY KEY (org_id, eye_id, snapshot_id, started_at)
) PARTITION BY RANGE (started_at);
CREATE INDEX collection_runs_target ON collection_runs (org_id, target_kind, target, method, started_at);
CREATE INDEX collection_runs_space ON collection_runs (org_id, address_space_id, method, started_at);
CREATE TABLE collection_runs_default PARTITION OF collection_runs DEFAULT;

-- The state of each method on each of its targets: when it was last covered, and whether the
-- last try succeeded. Times are by the eye's clock, held to the message bus's.
CREATE TABLE collection_coverage (
    org_id                 text        NOT NULL,
    eye_id                 text        NOT NULL,
    method                 text        NOT NULL,
    target_kind            text        NOT NULL CHECK (target_kind IN ('range', 'interface', 'device')),
    target                 text        NOT NULL,
    address_space_id       text,
    cidr                   cidr,
    -- When the first run arrived, or for method 'passive' the first event.
    since                  timestamptz NOT NULL,
    last_started_at        timestamptz NOT NULL,
    last_completed_at      timestamptz NOT NULL,
    last_ok                boolean     NOT NULL,
    last_error             text        NOT NULL DEFAULT '',
    -- The first run that covered all of it ends the baseline: what's found after that is news.
    first_ok_started_at    timestamptz,
    first_ok_completed_at  timestamptz,
    last_ok_started_at     timestamptz,
    last_ok_completed_at   timestamptz,
    -- What the eye left out by itself, and because it was told to, the last time.
    skipped                cidr[]      NOT NULL DEFAULT '{}',
    -- For ip_sweep: something answers over TCP on behalf of the whole range.
    blanket_responder      boolean     NOT NULL DEFAULT false,
    PRIMARY KEY (org_id, eye_id, method, target_kind, target),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes,
    CHECK (num_nulls(first_ok_started_at, first_ok_completed_at, last_ok_started_at, last_ok_completed_at) IN (0, 4))
);
CREATE INDEX collection_coverage_target ON collection_coverage (org_id, target_kind, target, method);

-- The times from which an eye had to throw data away. Silence from the eye means nothing
-- there.
CREATE TABLE collection_gaps (
    org_id      text        NOT NULL,
    eye_id      text        NOT NULL,
    message_id  text        NOT NULL,
    reason      text        NOT NULL, -- outbox_size, outbox_age, or a number this program doesn't know
    lost_from   timestamptz NOT NULL,
    lost_to     timestamptz NOT NULL,
    -- [{"source": "arp_sweep", "messages": 3}]
    losses      jsonb       NOT NULL,
    received_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, eye_id, message_id),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes,
    CHECK (lost_to >= lost_from)
);
CREATE INDEX collection_gaps_time ON collection_gaps (org_id, eye_id, lost_to);

-- When each collector was listening, as far as the eye could be heard from. A stretch ends
-- when the eye goes quiet, when its guard fails, or when the collector reports an error. In
-- between, silence means nothing.
CREATE TABLE eye_watches (
    org_id        text        NOT NULL,
    eye_id        text        NOT NULL,
    method        text        NOT NULL,
    watched_from  timestamptz NOT NULL,
    watched_until timestamptz NOT NULL,
    ended         boolean     NOT NULL DEFAULT false,
    PRIMARY KEY (org_id, eye_id, method, watched_from),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes,
    CHECK (watched_until >= watched_from)
) WITH (fillfactor = 70);
CREATE UNIQUE INDEX eye_watches_current ON eye_watches (org_id, eye_id, method) WHERE NOT ended;
CREATE INDEX eye_watches_until ON eye_watches (org_id, watched_until);

-- The newest answer of each address to an IP sweep. Its silence only means something to a
-- sweep that asks in the same way.
CREATE TABLE address_probes (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL,
    tcp_port         integer     NOT NULL CHECK (tcp_port BETWEEN 0 AND 65535), -- 0: ICMP
    answered_at      timestamptz NOT NULL,
    PRIMARY KEY (org_id, address_space_id, ip),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces
);

-- For the open bindings that have been quiet.
CREATE INDEX bindings_quiet ON bindings (org_id, last_observed) WHERE closed_at IS NULL;

-- What ingest noticed about each eye's messages.
CREATE TABLE eye_reception (
    org_id         text        NOT NULL,
    eye_id         text        NOT NULL,
    last_received  timestamptz NOT NULL,
    -- Since when it's been heard without a long break. What it didn't hear before that may
    -- have been said all the same.
    heard_since    timestamptz NOT NULL,
    -- How far the eye's clock was ahead the last time that it was by more than the tolerance,
    -- and when that was. Its evidence counts, but not from the future.
    clock_ahead    interval,
    clock_ahead_at timestamptz,
    PRIMARY KEY (org_id, eye_id),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes,
    CHECK ((clock_ahead IS NULL) = (clock_ahead_at IS NULL))
) WITH (fillfactor = 70);

GRANT SELECT, INSERT, DELETE ON snapshot_chunks TO panoptes_app;
GRANT SELECT, INSERT ON collection_runs TO panoptes_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON collection_coverage TO panoptes_app;
GRANT SELECT, INSERT, DELETE ON collection_gaps TO panoptes_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON eye_watches, address_probes TO panoptes_app;
GRANT SELECT, INSERT, UPDATE ON eye_reception TO panoptes_app;

-- +goose Down
DROP TABLE eye_reception;
DROP INDEX bindings_quiet;
DROP TABLE address_probes;
DROP TABLE eye_watches;
DROP TABLE collection_gaps;
DROP TABLE collection_coverage;
DROP TABLE collection_runs;
DROP TABLE snapshot_chunks;
