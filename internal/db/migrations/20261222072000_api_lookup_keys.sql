-- +goose Up

-- Keys for programs that ask the lookup API. A key is shown once, when it's made, and only a
-- hash of it is kept.
CREATE TABLE lookup_keys (
    org_id       text        NOT NULL REFERENCES organizations,
    key_id       text        NOT NULL,
    name         text        NOT NULL CHECK (name <> ''),
    secret_hash  bytea       NOT NULL UNIQUE CHECK (octet_length(secret_hash) = 32), -- SHA-256
    -- How many addresses it can look up in a minute.
    per_minute   integer     NOT NULL CHECK (per_minute > 0),
    created_by   text        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz, -- good to a few minutes
    revoked_at   timestamptz,
    PRIMARY KEY (org_id, key_id),
    FOREIGN KEY (org_id, created_by) REFERENCES users (org_id, user_id)
);

-- Where a key can look. The one at position 0 is where it looks if a request doesn't say.
CREATE TABLE lookup_key_spaces (
    org_id           text    NOT NULL,
    key_id           text    NOT NULL,
    address_space_id text    NOT NULL,
    position         integer NOT NULL CHECK (position >= 0),
    PRIMARY KEY (org_id, key_id, address_space_id),
    UNIQUE (org_id, key_id, position),
    FOREIGN KEY (org_id, key_id) REFERENCES lookup_keys,
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces
);

-- Who looked up what. One row for each request that a key made. The rows never change.
CREATE TABLE lookup_log (
    org_id            text        NOT NULL,
    lookup_id         text        NOT NULL,
    key_id            text        NOT NULL,
    looked_up_at      timestamptz NOT NULL,
    client            text        NOT NULL, -- the address it came from
    address_space_ids text[]      NOT NULL,
    ips               inet[]      NOT NULL,
    found             integer     NOT NULL, -- how many answers it got
    PRIMARY KEY (org_id, lookup_id, looked_up_at)
) PARTITION BY RANGE (looked_up_at);
CREATE INDEX lookup_log_key ON lookup_log (org_id, key_id, looked_up_at);
CREATE TABLE lookup_log_default PARTITION OF lookup_log DEFAULT;

GRANT SELECT, INSERT, UPDATE (last_used_at, revoked_at) ON lookup_keys TO panoptes_app;
GRANT SELECT, INSERT ON lookup_key_spaces, lookup_log TO panoptes_app;

-- +goose Down
DROP TABLE lookup_log;
DROP TABLE lookup_key_spaces;
DROP TABLE lookup_keys;
