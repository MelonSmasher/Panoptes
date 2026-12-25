-- +goose Up

-- When the binding's generation began, which is later than opened_at if the address had been
-- contested. Misses count from here. NULL if it was over before it was known.
ALTER TABLE bindings ADD COLUMN generation_at timestamptz;

-- A service can also end because the same one is announced on another port, or from other
-- addresses only.
ALTER TABLE passive_service_history DROP CONSTRAINT passive_service_history_end_reason_check,
    ADD CHECK (end_reason IN ('goodbye', 'unanswered', 'expired', 'replaced'));

-- +goose Down
ALTER TABLE passive_service_history DROP CONSTRAINT passive_service_history_end_reason_check,
    ADD CHECK (end_reason IN ('goodbye', 'unanswered', 'expired'));
ALTER TABLE bindings DROP COLUMN generation_at;
