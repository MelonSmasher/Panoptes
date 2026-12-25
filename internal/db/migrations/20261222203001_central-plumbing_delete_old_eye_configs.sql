-- Every change to a range or a schedule writes a new version of an eye's config. Only the newest
-- is ever used, so the relay deletes all but a few.

-- +goose Up
GRANT DELETE ON eye_configs TO panoptes_app;

-- +goose Down
REVOKE DELETE ON eye_configs FROM panoptes_app;
