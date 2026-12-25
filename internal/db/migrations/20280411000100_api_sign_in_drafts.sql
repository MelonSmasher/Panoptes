-- +goose Up

-- How people could sign in, once somebody has tested it. Nobody can sign in through a draft.
CREATE TABLE sign_on_drafts (
    org_id          text        NOT NULL REFERENCES organizations,
    draft_id        text        NOT NULL,
    name            text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 40),
    kind            text        NOT NULL CHECK (kind IN ('ldap')),
    config          jsonb       NOT NULL,
    secret          bytea       NOT NULL, -- encrypted, for this row only
    -- It goes up with every change. What was tested was tested_revision, and any other one wasn't.
    revision        bigint      NOT NULL DEFAULT 1 CHECK (revision > 0),
    tested_revision bigint,
    tested_at       timestamptz,
    passed          boolean     NOT NULL DEFAULT false,
    -- The directory's own permanent ID, as the last test that passed found it.
    directory       text,
    created_at      timestamptz NOT NULL,
    updated_at      timestamptz NOT NULL,
    PRIMARY KEY (org_id, draft_id),
    CHECK ((tested_revision IS NULL) = (tested_at IS NULL))
);
CREATE UNIQUE INDEX sign_on_drafts_name ON sign_on_drafts (org_id, lower(name));

-- Passwords that were sent to a directory and weren't right, or without an answer. A row is there before the password
-- goes out. The account is in it as a hash: for people, it's the permanent ID, and nobody's name.
CREATE TABLE sign_on_tries (
    org_id   text        NOT NULL REFERENCES organizations,
    try_id   text        NOT NULL,
    account  bytea       NOT NULL CHECK (octet_length(account) = 32), -- SHA-256
    tried_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, try_id)
);
CREATE INDEX sign_on_tries_account ON sign_on_tries (org_id, account, tried_at);

GRANT SELECT, INSERT, UPDATE, DELETE ON sign_on_drafts TO panoptes_app;
GRANT SELECT, INSERT, DELETE ON sign_on_tries TO panoptes_app;

-- +goose Down
DROP TABLE sign_on_tries;
DROP TABLE sign_on_drafts;
