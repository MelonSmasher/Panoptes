-- +goose Up
-- Housekeeping runs every minute, across organizations. Keep permanent
-- refusals and pages without a pending change out of the expiry indexes.
CREATE INDEX web_pages_other_at ON web_pages (other_at) WHERE other_at IS NOT NULL;
CREATE INDEX screen_looks_expiry ON screen_looks (looked_at) WHERE still_there IS DISTINCT FROM false AND outcome <> 'password';
CREATE INDEX camera_looks_expiry ON camera_looks (looked_at) WHERE outcome <> 'login';
CREATE INDEX stand_ins_expiry ON stand_ins (last_at);

-- +goose Down
DROP INDEX stand_ins_expiry;
DROP INDEX camera_looks_expiry;
DROP INDEX screen_looks_expiry;
DROP INDEX web_pages_other_at;
