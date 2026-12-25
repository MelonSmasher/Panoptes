-- +goose Up

-- For these two, the URL of the webhook is the channel's secret.
ALTER TABLE notification_channels DROP CONSTRAINT notification_channels_kind_check;
ALTER TABLE notification_channels ADD CONSTRAINT notification_channels_kind_check CHECK (kind IN ('webhook', 'email', 'matrix', 'slack', 'teams'));

-- +goose Down
DELETE FROM notification_subscriptions WHERE (org_id, channel_id) IN (SELECT org_id, channel_id FROM notification_channels WHERE kind IN ('slack', 'teams'));
DELETE FROM notification_channel_health WHERE (org_id, channel_id) IN (SELECT org_id, channel_id FROM notification_channels WHERE kind IN ('slack', 'teams'));
DELETE FROM alert_digest_items WHERE (org_id, channel_id) IN (SELECT org_id, channel_id FROM notification_channels WHERE kind IN ('slack', 'teams'));
DELETE FROM alert_deliveries WHERE (org_id, channel_id) IN (SELECT org_id, channel_id FROM notification_channels WHERE kind IN ('slack', 'teams'));
DELETE FROM notification_channels WHERE kind IN ('slack', 'teams');
ALTER TABLE notification_channels DROP CONSTRAINT notification_channels_kind_check;
ALTER TABLE notification_channels ADD CONSTRAINT notification_channels_kind_check CHECK (kind IN ('webhook', 'email', 'matrix'));
