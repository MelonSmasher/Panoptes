-- Starts from: constraint:users.users_password_or_link 99a19eb40e46

-- +goose Up

-- Somebody who's gone for good. The row stays, because whatever they did refers to it, and all that could let them in again is
-- gone. Their name has " (removed)" at its end, which nobody can choose: so everything that says who did something says that
-- too, and the name is free. The version before shows them as disabled, and can't enable them.
ALTER TABLE users
    ADD COLUMN removed_at timestamptz,
    DROP CONSTRAINT users_password_or_link,
    ADD CONSTRAINT users_password_or_link CHECK (CASE WHEN removed_at IS NULL THEN (password_hash IS NULL) = (link_issuer IS NOT NULL) ELSE password_hash IS NULL AND link_issuer IS NULL END),
    ADD CONSTRAINT users_removed_stay_out CHECK (removed_at IS NULL OR disabled_at IS NOT NULL);
GRANT UPDATE (removed_at) ON users TO panoptes_app;

-- +goose Down
ALTER TABLE users DROP CONSTRAINT users_removed_stay_out, DROP CONSTRAINT users_password_or_link;
UPDATE users SET password_hash = '$argon2id$none' WHERE removed_at IS NOT NULL;
ALTER TABLE users DROP COLUMN removed_at, ADD CONSTRAINT users_password_or_link CHECK ((password_hash IS NULL) = (link_issuer IS NOT NULL));
