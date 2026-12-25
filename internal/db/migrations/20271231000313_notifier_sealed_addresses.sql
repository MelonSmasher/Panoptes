-- +goose Up
-- data-format: 7

-- A webhook's whole address, encrypted like the secret next to it: many services have a secret in the path
-- or the query. What's in config is the beginning of it then, for people to see, and the version before would
-- take that for all of it. The key isn't in the database, so the notifier does this for the channels that are
-- here already, when it starts. NULL in a webhook: it hasn't yet, and config has all of the address.
ALTER TABLE notification_channels ADD COLUMN address bytea CHECK (deleted_at IS NULL OR address IS NULL);
GRANT UPDATE (address) ON notification_channels TO panoptes_app;

-- +goose Down
-- Nobody can put the addresses back into config from here.
ALTER TABLE notification_channels DROP COLUMN address;
