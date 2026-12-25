-- +goose Up

-- The full protobuf name of the message, which the relay sends as Panoptes-Type. NULL only
-- on rows written before this column existed, or by the release before it while an upgrade
-- rolls out. The relay works those out from the subject.
ALTER TABLE outbox ADD COLUMN message_type text CHECK (message_type <> '');

-- What a config was published as, so that it can be published again after the type for new
-- ones has moved on, and the hash an eye reports once it has applied it. Nothing wrote to
-- this table before now, so there are no rows without a type.
ALTER TABLE eye_configs
    ADD COLUMN message_type   text  NOT NULL CHECK (message_type <> ''),
    ADD COLUMN payload_sha256 bytea NOT NULL GENERATED ALWAYS AS (sha256(payload)) STORED;

-- The SHA-256 of the config the eye has applied, over the bytes it got from the eye-config
-- bucket. The same version with another hash means the database has been restored since.
ALTER TABLE eye_heartbeats
    ADD COLUMN applied_config_sha256 bytea CHECK (octet_length(applied_config_sha256) = 32),
    ADD CONSTRAINT eye_heartbeats_hash_has_version
        CHECK (applied_config_sha256 IS NULL OR applied_config_version IS NOT NULL);

-- When the api last published or wrote a config because the eye's heartbeat didn't match.
-- It does that at most once every few minutes for each eye.
ALTER TABLE eyes ADD COLUMN config_reconciled_at timestamptz;
GRANT UPDATE (config_reconciled_at) ON eyes TO panoptes_app;

-- +goose Down
ALTER TABLE eyes DROP COLUMN config_reconciled_at;
ALTER TABLE eye_heartbeats
    DROP CONSTRAINT eye_heartbeats_hash_has_version,
    DROP COLUMN applied_config_sha256;
ALTER TABLE eye_configs DROP COLUMN payload_sha256, DROP COLUMN message_type;
ALTER TABLE outbox DROP COLUMN message_type;
