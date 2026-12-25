-- +goose Up

-- When whoever a session belongs to last confirmed who they are: with their password, or by signing in with
-- their provider again. A session can be stolen, or left open. What it can't do by itself is what would let
-- credentials out, or outlast it. It's the session's and not the user's, or somebody who confirms it in one
-- place would do so for a stolen session in another.
ALTER TABLE sessions ADD COLUMN confirmed_at timestamptz NOT NULL DEFAULT 'epoch';
UPDATE sessions SET confirmed_at = created_at;
GRANT UPDATE (confirmed_at) ON sessions TO panoptes_app;

-- +goose Down
ALTER TABLE sessions DROP COLUMN confirmed_at;
