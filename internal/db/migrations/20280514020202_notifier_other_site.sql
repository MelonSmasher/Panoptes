-- +goose Up

-- Starts from: constraint:alert_digest_items.alert_digest_items_reason_check c8232e86af52
-- other_site: a web server has nothing any more for the name that it was asked by, and answers to another one.
ALTER TABLE alert_digest_items DROP CONSTRAINT alert_digest_items_reason_check;
ALTER TABLE alert_digest_items ADD CONSTRAINT alert_digest_items_reason_check
    CHECK (reason IN ('baseline', 'first_scan', 'new_data', 'new_rules', 'other_site', 'randomized', 'storm'));

-- +goose Down
UPDATE alert_digest_items SET reason = 'baseline' WHERE reason = 'other_site';
ALTER TABLE alert_digest_items DROP CONSTRAINT alert_digest_items_reason_check;
ALTER TABLE alert_digest_items ADD CONSTRAINT alert_digest_items_reason_check
    CHECK (reason IN ('baseline', 'first_scan', 'new_data', 'new_rules', 'randomized', 'storm'));
