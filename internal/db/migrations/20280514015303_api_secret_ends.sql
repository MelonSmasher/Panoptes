-- +goose Up

-- What people were told of the end of a provider's client secret: for which end, and how many days before it at most. Another secret has
-- another end, and they're told again.
ALTER TABLE sign_on_providers
    ADD COLUMN secret_told_for  date,
    ADD COLUMN secret_told_days integer,
    ADD CONSTRAINT sign_on_providers_secret_told CHECK ((secret_told_for IS NULL) = (secret_told_days IS NULL));
GRANT UPDATE (secret_told_for, secret_told_days) ON sign_on_providers TO panoptes_app;

-- +goose Down
ALTER TABLE sign_on_providers DROP CONSTRAINT sign_on_providers_secret_told, DROP COLUMN secret_told_days, DROP COLUMN secret_told_for;
