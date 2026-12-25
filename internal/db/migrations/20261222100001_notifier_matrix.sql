-- +goose Up

-- The devices that the notifier has been on Matrix. There's one at a time: another access
-- token brings another device, and then this one goes, with its keys.
CREATE TABLE matrix_devices (
    org_id     text        NOT NULL REFERENCES organizations,
    user_id    text        NOT NULL,
    device_id  text        NOT NULL,
    -- Goes up each time that a process takes the device over. Whoever wrote it last is the only
    -- one who may write keys, whatever another one believes.
    epoch      bigint      NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, user_id, device_id)
);

-- The keys of a device, and what it knows about those of others. Every value is encrypted, and
-- bound to its row (see internal/db/secrets). Only internal/notifier/matrix knows what's inside.
CREATE TABLE matrix_crypto (
    org_id    text  NOT NULL,
    user_id   text  NOT NULL,
    device_id text  NOT NULL,
    kind      text  NOT NULL,
    key       text  NOT NULL,
    value     bytea NOT NULL,
    PRIMARY KEY (org_id, user_id, device_id, kind, key),
    FOREIGN KEY (org_id, user_id, device_id) REFERENCES matrix_devices ON DELETE CASCADE
);

GRANT SELECT, INSERT, DELETE, UPDATE (epoch) ON matrix_devices TO panoptes_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON matrix_crypto TO panoptes_app;

-- +goose Down
DROP TABLE matrix_crypto;
DROP TABLE matrix_devices;
