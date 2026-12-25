-- +goose Up

-- Messages waiting for the relay to publish them. A state change and its messages are
-- written in one transaction, so there's never one without the other. The relay deletes
-- a row once NATS has acknowledged it, so this table is normally empty.
--
-- There's no foreign key to organizations: it would lock the same row on every insert.
CREATE TABLE outbox (
    -- The order rows were inserted in, which IDs made on different hosts don't give.
    seq          bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- The message's own ID, a ULID, published as Nats-Msg-Id. A restored database can hand
    -- out a seq that NATS has already seen, but never an ID.
    id           text        NOT NULL,
    org_id       text        NOT NULL,
    subject      text        NOT NULL,
    -- Only the newest message on this subject matters, so it replaces the ones before it.
    latest_only  boolean     NOT NULL,
    -- A hash of the subject. A relay works on one shard at a time and no two share one, so
    -- messages on one subject are never published by two relays at once.
    shard        smallint    NOT NULL CHECK (shard >= 0),
    payload      bytea       NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    -- After a failure, when to try this row again.
    available_at timestamptz NOT NULL DEFAULT now(),
    attempts     integer     NOT NULL DEFAULT 0,
    last_error   text
) WITH (
    -- Rows live for moments, so vacuum by how many died, not by what share.
    autovacuum_vacuum_scale_factor = 0, autovacuum_vacuum_threshold = 2000
);
CREATE INDEX outbox_shard ON outbox (shard, seq);
CREATE INDEX outbox_latest_only ON outbox (subject, seq) WHERE latest_only;

GRANT SELECT, INSERT, DELETE, UPDATE (available_at, attempts, last_error) ON outbox TO panoptes_app;

-- +goose Down
DROP TABLE outbox;
