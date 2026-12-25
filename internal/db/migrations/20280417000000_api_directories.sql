-- +goose Up

-- A directory that people sign in with. Those from files have their settings there, and nothing in these columns.
ALTER TABLE sign_on_providers
    ADD COLUMN kind       text NOT NULL DEFAULT 'oidc' CHECK (kind IN ('oidc', 'ldap')),
    ADD COLUMN name       text,
    ADD COLUMN config     jsonb,
    ADD COLUMN secret     bytea, -- encrypted, for this row only
    -- It goes up whenever a draft takes the place of what's here. An answer from before that doesn't count.
    ADD COLUMN revision   bigint NOT NULL DEFAULT 1,
    -- Nobody signs in through it while it's off. Its people stay linked to it.
    ADD COLUMN off_since  timestamptz,
    -- The server that answered last is asked first.
    ADD COLUMN last_server text,
    -- The directory has refused the service account: until then, none of our servers asks again.
    ADD COLUMN waits_until timestamptz,
    -- Since when nobody could be asked, and when somebody was last. For the page and the doctor.
    ADD COLUMN unasked_since timestamptz,
    ADD COLUMN asked_at   timestamptz,
    ADD CONSTRAINT sign_on_providers_directory CHECK (kind <> 'ldap' OR (name IS NOT NULL AND config IS NOT NULL AND secret IS NOT NULL AND NOT from_files));
GRANT UPDATE (name, config, secret, revision, off_since, last_server, waits_until, unasked_since, asked_at, removed_at) ON sign_on_providers TO panoptes_app;

-- Which one a draft changes, and what that was when it began. Without one, it's for a new one.
ALTER TABLE sign_on_drafts
    ADD COLUMN provider_id text,
    ADD COLUMN based_on    bigint,
    -- The revision through which an administrator has signed in, as a test.
    ADD COLUMN proved_revision bigint,
    ADD CONSTRAINT sign_on_drafts_provider FOREIGN KEY (org_id, provider_id) REFERENCES sign_on_providers,
    ADD CONSTRAINT sign_on_drafts_based CHECK ((provider_id IS NULL) = (based_on IS NULL));

-- What the directory has said about people when nobody was there to sign in. Two clear answers in a row shut somebody
-- out. An answer that isn't clear leaves no trace here.
CREATE TABLE sign_on_checks (
    org_id     text        NOT NULL,
    user_id    text        NOT NULL,
    -- When the question went out that somebody was out, for the first time in a row.
    out_since  timestamptz NOT NULL,
    -- Whom it was about, and at which directory with which settings. An answer about anything else is a first one.
    subject     text       NOT NULL,
    provider_id text       NOT NULL,
    revision    bigint     NOT NULL,
    PRIMARY KEY (org_id, user_id),
    FOREIGN KEY (org_id, user_id) REFERENCES users
);
GRANT SELECT, INSERT, UPDATE, DELETE ON sign_on_checks TO panoptes_app;

-- What became of a service account's password, and whose it was: a directory's with its revision, or empty for a draft's. Only a
-- refusal says that it's wrong.
ALTER TABLE sign_on_tries
    ADD COLUMN state    text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'refused', 'lost')),
    ADD COLUMN settings text NOT NULL DEFAULT '';
GRANT UPDATE (state) ON sign_on_tries TO panoptes_app;

-- How often an administrator has disabled or enabled somebody, or removed their link. What a directory says only counts if
-- that's still the same as when it was asked.
ALTER TABLE users ADD COLUMN decided bigint NOT NULL DEFAULT 0;
GRANT UPDATE (decided) ON users TO panoptes_app;

-- Whose password has been reset in the directory, and when we first saw that: Active Directory says that it is so, and not
-- since when. Sessions from before that end. The row goes once they've chosen another one.
CREATE TABLE sign_on_resets (
    org_id  text        NOT NULL,
    user_id text        NOT NULL,
    subject text        NOT NULL,
    seen_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, user_id),
    FOREIGN KEY (org_id, user_id) REFERENCES users
);
GRANT SELECT, INSERT, UPDATE, DELETE ON sign_on_resets TO panoptes_app;

-- The directory, as it was when somebody proved who they are there. A link only comes about if it's still like that.
-- Those of single sign-on have neither.
ALTER TABLE sign_on_links ADD COLUMN provider_id text, ADD COLUMN provider_revision bigint;

-- A key or a token that pauses has its real hash here, and a random one in secret_hash. So wherever it's looked up, also
-- by the version before and by the functions for enrolling, it's one that there isn't.
ALTER TABLE lookup_keys ADD COLUMN paused_hash bytea UNIQUE CHECK (octet_length(paused_hash) = 32);
ALTER TABLE enrollment_tokens ADD COLUMN paused_hash bytea UNIQUE CHECK (octet_length(paused_hash) = 32);
ALTER TABLE worker_tokens ADD COLUMN paused_hash bytea UNIQUE CHECK (octet_length(paused_hash) = 32);
GRANT UPDATE (secret_hash, paused_hash) ON lookup_keys, enrollment_tokens, worker_tokens TO panoptes_app;

-- +goose Down
-- Whatever pauses mustn't work again only because nobody knows any more that it does.
ALTER TABLE worker_tokens DROP COLUMN paused_hash;
ALTER TABLE enrollment_tokens DROP COLUMN paused_hash;
ALTER TABLE lookup_keys DROP COLUMN paused_hash;
ALTER TABLE sign_on_links DROP COLUMN provider_revision, DROP COLUMN provider_id;
ALTER TABLE users DROP COLUMN decided;
ALTER TABLE sign_on_tries DROP COLUMN settings, DROP COLUMN state;
DROP TABLE sign_on_resets;
DROP TABLE sign_on_checks;
ALTER TABLE sign_on_drafts DROP COLUMN proved_revision, DROP COLUMN based_on, DROP COLUMN provider_id;
DELETE FROM sign_on_trips WHERE provider_id IN (SELECT provider_id FROM sign_on_providers WHERE kind = 'ldap');
DELETE FROM sign_on_providers WHERE kind = 'ldap';
ALTER TABLE sign_on_providers DROP CONSTRAINT sign_on_providers_directory, DROP COLUMN asked_at, DROP COLUMN unasked_since, DROP COLUMN waits_until, DROP COLUMN last_server,
    DROP COLUMN off_since, DROP COLUMN revision, DROP COLUMN secret, DROP COLUMN config, DROP COLUMN name, DROP COLUMN kind;
