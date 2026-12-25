-- +goose Up

-- People on their way to a provider of single sign-on, and back. Each trip is used up when somebody comes
-- back, and is over after ten minutes. The browser has the state in a cookie. Nobody can finish a trip with
-- what's here.
CREATE TABLE sign_on_trips (
    org_id     text        NOT NULL REFERENCES organizations,
    state_hash bytea       NOT NULL UNIQUE CHECK (octet_length(state_hash) = 32), -- SHA-256
    nonce_hash bytea       NOT NULL CHECK (octet_length(nonce_hash) = 32),        -- SHA-256
    verifier   text        NOT NULL,                                              -- of PKCE
    return_to  text        NOT NULL CHECK (return_to LIKE '/%'),
    -- Only for somebody who's signed in, and wants to be linked. The cookie of their session doesn't come
    -- along on the way back, so this has to know which one it was. It can have ended by then.
    session_id text,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, state_hash)
);
CREATE INDEX sign_on_trips_end ON sign_on_trips (expires_at);

-- Who came back to be linked. It takes another word from the session that began it.
CREATE TABLE sign_on_links (
    org_id          text        NOT NULL,
    session_id      text        NOT NULL,
    issuer          text        NOT NULL,
    subject         text        NOT NULL,
    username        text        NOT NULL,
    name            text        NOT NULL,
    email           text        NOT NULL,
    email_confirmed boolean     NOT NULL, -- by the provider
    expires_at      timestamptz NOT NULL,
    PRIMARY KEY (org_id, session_id),
    FOREIGN KEY (org_id, session_id) REFERENCES sessions ON DELETE CASCADE
);

-- People whom the provider knows, and nobody here does. They have no account and no session: an
-- administrator lets them in, or turns them away. Everything but the issuer and the subject is what the
-- provider says, and somebody could have chosen it.
CREATE TABLE sign_on_waiting (
    org_id          text        NOT NULL REFERENCES organizations,
    waiting_id      text        NOT NULL,
    issuer          text        NOT NULL CHECK (char_length(issuer) BETWEEN 1 AND 500),
    subject         text        NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 255),
    username        text        NOT NULL,
    name            text        NOT NULL,
    email           text        NOT NULL,
    email_confirmed boolean     NOT NULL,
    first_seen      timestamptz NOT NULL,
    last_seen       timestamptz NOT NULL,
    PRIMARY KEY (org_id, waiting_id),
    UNIQUE (issuer, subject)
);

GRANT SELECT, INSERT, DELETE ON sign_on_trips TO panoptes_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON sign_on_links, sign_on_waiting TO panoptes_app;
GRANT UPDATE (expires_at) ON sessions TO panoptes_app;

-- +goose Down
REVOKE UPDATE (expires_at) ON sessions FROM panoptes_app;
DROP TABLE sign_on_waiting;
DROP TABLE sign_on_links;
DROP TABLE sign_on_trips;
