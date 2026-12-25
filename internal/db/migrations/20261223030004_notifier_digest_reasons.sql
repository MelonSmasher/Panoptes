-- +goose Up

-- first_scan: what the first scan of a new device found.
-- new_data: what new data about vulnerabilities has brought to light.
ALTER TABLE alert_digest_items DROP CONSTRAINT alert_digest_items_reason_check;
ALTER TABLE alert_digest_items ADD CONSTRAINT alert_digest_items_reason_check
    CHECK (reason IN ('baseline', 'first_scan', 'new_data', 'randomized', 'storm'));

-- +goose Down
UPDATE alert_digest_items SET reason = 'baseline' WHERE reason IN ('first_scan', 'new_data');
ALTER TABLE alert_digest_items DROP CONSTRAINT alert_digest_items_reason_check;
ALTER TABLE alert_digest_items ADD CONSTRAINT alert_digest_items_reason_check CHECK (reason IN ('baseline', 'randomized', 'storm'));
