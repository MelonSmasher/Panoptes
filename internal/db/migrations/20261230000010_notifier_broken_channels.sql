-- +goose Up

-- When the other channels were last told that nothing gets through this one. It's once a day.
ALTER TABLE notification_channel_health ADD COLUMN told_at timestamptz;

-- +goose Down
ALTER TABLE notification_channel_health DROP COLUMN told_at;
