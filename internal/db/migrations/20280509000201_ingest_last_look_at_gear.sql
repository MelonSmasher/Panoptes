-- +goose Up
SET LOCAL lock_timeout = '3s';

-- Only decide which devices need a last look. Automatic retirement stays off.
ALTER TABLE organizations ADD COLUMN gear_silent_weeks smallint NOT NULL DEFAULT 0 CHECK (gear_silent_weeks >= 0);
GRANT UPDATE (gear_silent_weeks) ON organizations TO panoptes_app;

-- +goose Down
ALTER TABLE organizations DROP COLUMN gear_silent_weeks;
