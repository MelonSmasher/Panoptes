-- +goose Up

-- The people who can sign in.
CREATE TABLE users (
    org_id            text        NOT NULL REFERENCES organizations,
    user_id           text        NOT NULL CHECK (user_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    username          text        NOT NULL CHECK (username <> ''),
    -- admin: also manages users and lookup keys.
    role              text        NOT NULL CHECK (role IN ('member', 'admin')),
    -- Argon2id with its parameters and salt, in the PHC format.
    password_hash     text        NOT NULL CHECK (password_hash LIKE '$argon2id$%'),
    created_at        timestamptz NOT NULL DEFAULT now(),
    last_signed_in_at timestamptz,
    -- They can't sign in any more. The row stays, because edits refer to it.
    disabled_at       timestamptz,
    PRIMARY KEY (org_id, user_id)
);
-- Signing in takes only a name, so it's unique over all organizations, in any case. A
-- disabled user's name is free again.
CREATE UNIQUE INDEX users_username ON users (lower(username)) WHERE disabled_at IS NULL;

-- Who's signed in. The browser has the token, and only a hash of it is kept here.
CREATE TABLE sessions (
    org_id       text        NOT NULL,
    session_id   text        NOT NULL,
    user_id      text        NOT NULL,
    token_hash   bytea       NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32), -- SHA-256
    created_at   timestamptz NOT NULL DEFAULT now(),
    -- Good to a few minutes. A session that isn't used for days ends early.
    last_used_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    PRIMARY KEY (org_id, session_id),
    FOREIGN KEY (org_id, user_id) REFERENCES users,
    CHECK (expires_at > created_at)
);
CREATE INDEX sessions_user ON sessions (org_id, user_id);
CREATE INDEX sessions_expiry ON sessions (expires_at);

GRANT SELECT, INSERT, UPDATE (username, role, password_hash, last_signed_in_at, disabled_at) ON users TO panoptes_app;
GRANT SELECT, INSERT, DELETE, UPDATE (last_used_at) ON sessions TO panoptes_app;

-- +goose Down
DROP TABLE sessions;
DROP TABLE users;
