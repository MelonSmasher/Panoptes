-- +goose Up

-- A worker connects to devices to find out what they run. An admin creates it, says which
-- address spaces it's for, and then lets it enroll. Like an eye's, its row outlives its keys.
CREATE TABLE workers (
    org_id     text        NOT NULL REFERENCES organizations,
    worker_id  text        NOT NULL CHECK (worker_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    name       text        NOT NULL CHECK (name <> ''),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, worker_id),
    UNIQUE (org_id, name)
);

-- The address spaces whose devices a worker may connect to. It gets no jobs of others, and
-- results about others are refused.
CREATE TABLE worker_address_spaces (
    org_id           text NOT NULL,
    worker_id        text NOT NULL,
    address_space_id text NOT NULL,
    PRIMARY KEY (org_id, worker_id, address_space_id),
    FOREIGN KEY (org_id, worker_id) REFERENCES workers,
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces ON DELETE CASCADE
);
CREATE INDEX worker_address_spaces_space ON worker_address_spaces (org_id, address_space_id);

-- The public keys a worker has enrolled with. At most one is active.
CREATE TABLE worker_keys (
    org_id      text        NOT NULL,
    worker_id   text        NOT NULL,
    nkey        text        NOT NULL UNIQUE CHECK (nkey ~ '^U[A-Z2-7]{55}$'),
    enrolled_at timestamptz NOT NULL DEFAULT now(),
    revoked_at  timestamptz,
    PRIMARY KEY (org_id, worker_id, nkey),
    FOREIGN KEY (org_id, worker_id) REFERENCES workers
);
CREATE UNIQUE INDEX worker_keys_active ON worker_keys (org_id, worker_id) WHERE revoked_at IS NULL;

-- One-time tokens that let a worker enroll. Each is for one worker, and enrolling with it
-- replaces the keys that the worker had.
CREATE TABLE worker_tokens (
    org_id      text        NOT NULL,
    token_id    text        NOT NULL,
    worker_id   text        NOT NULL,
    secret_hash bytea       NOT NULL UNIQUE CHECK (octet_length(secret_hash) = 32), -- SHA-256
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    revoked_at  timestamptz,
    used_at     timestamptz,
    PRIMARY KEY (org_id, token_id),
    FOREIGN KEY (org_id, worker_id) REFERENCES workers,
    CHECK (expires_at > created_at)
);

GRANT SELECT, INSERT, UPDATE (name) ON workers TO panoptes_app;
GRANT SELECT, INSERT, DELETE ON worker_address_spaces TO panoptes_app;
GRANT SELECT, INSERT, UPDATE (revoked_at) ON worker_keys TO panoptes_app;
GRANT SELECT, INSERT, UPDATE (revoked_at, used_at) ON worker_tokens TO panoptes_app;

-- +goose Down
DROP TABLE worker_tokens;
DROP TABLE worker_keys;
DROP TABLE worker_address_spaces;
DROP TABLE workers;
