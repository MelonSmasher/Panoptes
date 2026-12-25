-- +goose Up
-- When people were last told that an eye reports far more changes than its hosts can account for.
ALTER TABLE eye_allowances ADD COLUMN changes_told_at timestamptz;

-- +goose Down
ALTER TABLE eye_allowances DROP COLUMN changes_told_at;
