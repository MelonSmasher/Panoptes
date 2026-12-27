-- +goose Up

SET LOCAL lock_timeout = '3s';
ALTER TABLE alert_digest_items VALIDATE CONSTRAINT alert_digest_items_reason_check;

-- +goose Down
-- The way down of the other migration puts the old one back.
SELECT 1;
