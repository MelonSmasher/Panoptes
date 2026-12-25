-- +goose Up

-- An eye has a total, besides the budget of each of its interfaces and switches.
ALTER TABLE newcomer_budgets DROP CONSTRAINT newcomer_budgets_kind_check,
    ADD CONSTRAINT newcomer_budgets_kind_check CHECK (kind IN ('interface', 'switch', 'eye'));

-- +goose Down
DELETE FROM newcomer_budgets WHERE kind = 'eye';
ALTER TABLE newcomer_budgets DROP CONSTRAINT newcomer_budgets_kind_check,
    ADD CONSTRAINT newcomer_budgets_kind_check CHECK (kind IN ('interface', 'switch'));
