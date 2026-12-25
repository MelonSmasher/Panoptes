-- +goose Up

-- Somebody signs in either with a password, or through a provider of single sign-on. The two that say who
-- they are there are the issuer, which is the provider's address, and the subject, which is what it calls
-- them. A name or an email address wouldn't do: somebody else can get those.
ALTER TABLE users
    ALTER COLUMN password_hash DROP NOT NULL,
    ADD COLUMN link_issuer  text CHECK (char_length(link_issuer) BETWEEN 1 AND 500),
    ADD COLUMN link_subject text CHECK (char_length(link_subject) BETWEEN 1 AND 255),
    ADD COLUMN linked_at    timestamptz,
    -- Never both: a password that nobody uses any more is one that nobody changes either. Never neither.
    ADD CONSTRAINT users_password_or_link CHECK ((password_hash IS NULL) = (link_issuer IS NOT NULL)),
    ADD CONSTRAINT users_whole_link CHECK ((link_issuer IS NULL) = (link_subject IS NULL) AND (link_issuer IS NULL) = (linked_at IS NULL));
-- Of everybody, also of those who are disabled: they mustn't come back under another name.
CREATE UNIQUE INDEX users_link ON users (link_issuer, link_subject) WHERE link_issuer IS NOT NULL;
GRANT UPDATE (link_issuer, link_subject, linked_at) ON users TO panoptes_app;

-- +goose Down
-- Without a password, nobody could tell who they are.
UPDATE users SET password_hash = '$argon2id$none', link_issuer = NULL, link_subject = NULL, linked_at = NULL, disabled_at = coalesce(disabled_at, now()) WHERE password_hash IS NULL;
DROP INDEX users_link;
ALTER TABLE users DROP CONSTRAINT users_password_or_link, DROP CONSTRAINT users_whole_link, DROP COLUMN link_issuer, DROP COLUMN link_subject, DROP COLUMN linked_at, ALTER COLUMN password_hash SET NOT NULL;
