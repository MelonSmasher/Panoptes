-- +goose Up

-- Whose word moved the address, for putting the next change there down to somebody: {"opened": "east",
-- "undid": "west", "closed": "east"}. Eyes, and polled devices.
ALTER TABLE bindings ADD COLUMN blame jsonb NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE bindings DROP COLUMN blame;
