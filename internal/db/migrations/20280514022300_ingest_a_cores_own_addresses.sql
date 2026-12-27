-- +goose Up
-- Since which reading of the interfaces this one has been up with that address in its name, in each one. NULL: it isn't up.
ALTER TABLE infrastructure_named_addresses ADD COLUMN up_since timestamptz;

-- +goose Down
ALTER TABLE infrastructure_named_addresses DROP COLUMN up_since;
