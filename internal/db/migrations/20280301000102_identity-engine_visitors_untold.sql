-- +goose Up

-- Nobody has been told of the device yet, because it could be a visitor. That lasts for minutes.
ALTER TABLE devices ADD COLUMN untold boolean NOT NULL DEFAULT false;
CREATE INDEX devices_untold ON devices (org_id, first_seen) WHERE untold;

-- +goose Down
DROP INDEX devices_untold;
ALTER TABLE devices DROP COLUMN untold;
