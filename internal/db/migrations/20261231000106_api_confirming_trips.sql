-- +goose Up

-- Somebody who's signed in and has no password here goes to the provider to confirm who they are. The other
-- trips with a session are to link its user.
ALTER TABLE sign_on_trips ADD COLUMN confirms boolean NOT NULL DEFAULT false CHECK (NOT confirms OR session_id IS NOT NULL);

-- +goose Down
ALTER TABLE sign_on_trips DROP COLUMN confirms;
