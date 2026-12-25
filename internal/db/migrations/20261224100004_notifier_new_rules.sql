-- +goose Up

-- new_rules: what comes to light because Panoptes compares versions by other rules than before.
ALTER TABLE alert_digest_items DROP CONSTRAINT alert_digest_items_reason_check;
ALTER TABLE alert_digest_items ADD CONSTRAINT alert_digest_items_reason_check
    CHECK (reason IN ('baseline', 'first_scan', 'new_data', 'new_rules', 'randomized', 'storm'));

-- +goose Down
UPDATE alert_digest_items SET reason = 'new_data' WHERE reason = 'new_rules';
ALTER TABLE alert_digest_items DROP CONSTRAINT alert_digest_items_reason_check;
ALTER TABLE alert_digest_items ADD CONSTRAINT alert_digest_items_reason_check
    CHECK (reason IN ('baseline', 'first_scan', 'new_data', 'randomized', 'storm'));
