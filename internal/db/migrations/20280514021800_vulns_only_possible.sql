-- +goose Up

-- Starts from: constraint:alert_digest_items.alert_digest_items_reason_check b90e0e70a7f2
-- only_possible: attackers use a vulnerability that the device may have, and its maker names the version.
-- Alerts are written to this table all the time, so nobody may wait here for long. What's in there already is looked at in a migration of
-- its own, which holds nobody up.
SET LOCAL lock_timeout = '3s';
ALTER TABLE alert_digest_items DROP CONSTRAINT alert_digest_items_reason_check;
ALTER TABLE alert_digest_items ADD CONSTRAINT alert_digest_items_reason_check
    CHECK (reason IN ('baseline', 'first_scan', 'new_data', 'new_rules', 'only_possible', 'other_site', 'randomized', 'storm')) NOT VALID;

-- +goose Down
SET LOCAL lock_timeout = '3s';
UPDATE alert_digest_items SET reason = 'baseline' WHERE reason = 'only_possible';
ALTER TABLE alert_digest_items DROP CONSTRAINT alert_digest_items_reason_check;
ALTER TABLE alert_digest_items ADD CONSTRAINT alert_digest_items_reason_check
    CHECK (reason IN ('baseline', 'first_scan', 'new_data', 'new_rules', 'other_site', 'randomized', 'storm')) NOT VALID;
ALTER TABLE alert_digest_items VALIDATE CONSTRAINT alert_digest_items_reason_check;
