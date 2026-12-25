-- +goose Up

-- Since when an eye's newest config lacks the SNMP credentials of the devices that it polls,
-- because whoever wrote it has no key to open them: the role enrollment, on purpose. The api
-- writes a whole one then, and gets to know of it on the channel eye_config_incomplete. NULL: the
-- config has everything.
ALTER TABLE eyes ADD COLUMN config_incomplete_since timestamptz;
GRANT UPDATE (config_incomplete_since) ON eyes TO panoptes_app;
CREATE INDEX eyes_with_incomplete_configs ON eyes (config_incomplete_since) WHERE config_incomplete_since IS NOT NULL;

-- +goose Down
DROP INDEX eyes_with_incomplete_configs;
ALTER TABLE eyes DROP COLUMN config_incomplete_since;
