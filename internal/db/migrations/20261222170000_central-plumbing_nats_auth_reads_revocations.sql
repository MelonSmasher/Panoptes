-- +goose Up

-- The process with the NATS operator's key tells the server who has been revoked. It has a login of
-- its own, and this is all that it may read.
GRANT SELECT (nkey, revoked_at) ON eye_keys, worker_keys TO panoptes_nats_auth;

-- +goose Down
REVOKE SELECT (nkey, revoked_at) ON eye_keys, worker_keys FROM panoptes_nats_auth;
