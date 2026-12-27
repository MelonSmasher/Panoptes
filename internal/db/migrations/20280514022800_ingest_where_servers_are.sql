-- +goose Up

-- The address that a server's last list came from, and since when they come from there. It's what Panoptes saw, and not what the server says, so
-- it can be another machine's that passes its connections on. NULL: nothing has come since this is kept.
ALTER TABLE lease_servers ADD COLUMN sent_from inet, ADD COLUMN sent_from_since timestamptz;
ALTER TABLE signin_servers ADD COLUMN sent_from inet, ADD COLUMN sent_from_since timestamptz;

-- +goose Down
ALTER TABLE signin_servers DROP COLUMN sent_from_since, DROP COLUMN sent_from;
ALTER TABLE lease_servers DROP COLUMN sent_from_since, DROP COLUMN sent_from;
