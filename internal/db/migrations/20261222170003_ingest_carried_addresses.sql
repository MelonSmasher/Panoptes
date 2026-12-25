-- +goose Up

-- On which ports a switch has the addresses of the other polled devices, by their IDs:
-- {"sw2": ["0/8"]}. It follows from its forwarding tables, and it's kept because those are long.
ALTER TABLE infrastructure_state ADD COLUMN carries jsonb NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE infrastructure_state DROP COLUMN carries;
