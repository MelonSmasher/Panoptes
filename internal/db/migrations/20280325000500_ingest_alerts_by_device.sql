-- +goose Up
-- is_alerted checks the device and its merged parts for every candidate in
-- the deletion forecast. The time index alone misses undelivered alerts.
CREATE INDEX alerts_device ON alerts (org_id, (content -> 'event' -> 'device' ->> 'id'));
CREATE INDEX alert_digest_items_device ON alert_digest_items (org_id, (content -> 'device' ->> 'id')) WHERE alert_id IS NULL;
CREATE INDEX alert_rule_matches_device ON alert_rule_matches (org_id, device_id) WHERE gone_at IS NULL;

-- +goose Down
DROP INDEX alert_rule_matches_device;
DROP INDEX alert_digest_items_device;
DROP INDEX alerts_device;
