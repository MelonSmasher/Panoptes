-- +goose Up

-- What caused the alert. NULL for digests and test messages. The notifier counts by it, to tell
-- when a subscription has had too many.
ALTER TABLE alerts ADD COLUMN trigger text;
CREATE INDEX alerts_trigger ON alerts (org_id, trigger, created_at) WHERE trigger IS NOT NULL;

-- storm: there were too many to send one by one.
ALTER TABLE alert_digest_items DROP CONSTRAINT alert_digest_items_reason_check;
ALTER TABLE alert_digest_items ADD CONSTRAINT alert_digest_items_reason_check CHECK (reason IN ('baseline', 'randomized', 'storm'));
CREATE INDEX alert_digest_items_storm ON alert_digest_items (org_id, channel_id, trigger, added_at) WHERE reason = 'storm';

-- +goose Down
DROP INDEX alert_digest_items_storm;
DELETE FROM alert_digest_items WHERE reason = 'storm';
ALTER TABLE alert_digest_items DROP CONSTRAINT alert_digest_items_reason_check;
ALTER TABLE alert_digest_items ADD CONSTRAINT alert_digest_items_reason_check CHECK (reason IN ('baseline', 'randomized'));
DROP INDEX alerts_trigger;
ALTER TABLE alerts DROP COLUMN trigger;
