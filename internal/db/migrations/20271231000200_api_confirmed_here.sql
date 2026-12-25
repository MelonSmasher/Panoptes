-- +goose Up

-- The hash of a cookie that whoever confirms who they are gets, and nobody else who has the session. A copy of
-- the session's own cookie could have been taken long before that. Without it, confirmed_at counts for nothing.
-- Sessions from before this have none, so they have to confirm it once.
ALTER TABLE sessions ADD COLUMN confirmed_by bytea CHECK (octet_length(confirmed_by) = 32); -- SHA-256
GRANT UPDATE (confirmed_by) ON sessions TO panoptes_app;

-- +goose Down
ALTER TABLE sessions DROP COLUMN confirmed_by;
