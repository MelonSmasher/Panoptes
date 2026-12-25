-- Users can say that two devices are one, or that one is two, and take that back.

-- +goose Up
-- A user has decided whose it is. No rule takes it away from its device, or merges that into another.
ALTER TABLE device_macs ADD COLUMN by_hand boolean NOT NULL DEFAULT false;
-- For a merge that's undone.
GRANT DELETE ON device_aliases TO panoptes_app;

-- +goose Down
REVOKE DELETE ON device_aliases FROM panoptes_app;
ALTER TABLE device_macs DROP COLUMN by_hand;
