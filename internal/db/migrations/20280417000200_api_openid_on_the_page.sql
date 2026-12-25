-- +goose Up

-- Drafts of providers of single sign-on. They aren't in sign_on_drafts, because the version before takes whatever is there for a
-- directory.
CREATE TABLE sign_on_provider_drafts (
    org_id          text        NOT NULL REFERENCES organizations,
    draft_id        text        NOT NULL,
    name            text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 40),
    config          jsonb       NOT NULL,
    secret          bytea       NOT NULL, -- encrypted, for this row only
    -- It goes up with every change. What was tested was tested_revision, and any other one wasn't.
    revision        bigint      NOT NULL DEFAULT 1 CHECK (revision > 0),
    tested_revision bigint,
    tested_at       timestamptz,
    passed          boolean     NOT NULL DEFAULT false,
    -- The revision through which an administrator has signed in, as the second half of a test.
    proved_revision bigint,
    -- Which first half that belongs to. Each one gets another ID.
    test_id         text,
    -- What the last test of this revision has shown. Whoever signs in for it does that in another window.
    last_test       jsonb,
    -- The ID that the provider will have once it's on. Its return address has that in it, and somebody has to enter that address at
    -- the provider before anything can be tested.
    return_id       text        NOT NULL,
    -- Which provider it changes, and what that was when it began. Without one, it's for a new one.
    provider_id     text,
    based_on        bigint,
    created_at      timestamptz NOT NULL,
    updated_at      timestamptz NOT NULL,
    PRIMARY KEY (org_id, draft_id),
    FOREIGN KEY (org_id, provider_id) REFERENCES sign_on_providers,
    CHECK ((tested_revision IS NULL) = (tested_at IS NULL)),
    CHECK ((provider_id IS NULL) = (based_on IS NULL))
);
CREATE UNIQUE INDEX sign_on_provider_drafts_name ON sign_on_provider_drafts (org_id, lower(name));
GRANT SELECT, INSERT, UPDATE, DELETE ON sign_on_provider_drafts TO panoptes_app;

ALTER TABLE sign_on_trips
    -- A trip that only tests a draft, and which first half it belongs to. Nobody gets a session by that. The version before can't
    -- finish one, because it has no provider.
    ADD COLUMN draft_id text, ADD COLUMN draft_test text,
    -- What the provider was like when somebody left. If it's another by the time that they're back, their trip is over. So is one from
    -- the version before, which doesn't write this down.
    ADD COLUMN provider_revision bigint;

-- +goose Down
DELETE FROM sign_on_trips WHERE draft_id IS NOT NULL;
ALTER TABLE sign_on_trips DROP COLUMN provider_revision, DROP COLUMN draft_test, DROP COLUMN draft_id;
DROP TABLE sign_on_provider_drafts;
