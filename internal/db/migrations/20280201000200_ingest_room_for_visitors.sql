-- +goose Up

-- visitors: the room for visitors on an interface that has other networks too (with its eye), or on a switch (without
-- one). The target is the same as for the others there.
ALTER TABLE newcomer_budgets DROP CONSTRAINT newcomer_budgets_kind_check,
    ADD CONSTRAINT newcomer_budgets_kind_check CHECK (kind IN ('interface', 'switch', 'eye', 'visitors'));

-- +goose Down
DELETE FROM newcomer_budgets WHERE kind = 'visitors';
ALTER TABLE newcomer_budgets DROP CONSTRAINT newcomer_budgets_kind_check,
    ADD CONSTRAINT newcomer_budgets_kind_check CHECK (kind IN ('interface', 'switch', 'eye'));
