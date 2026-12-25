-- +goose Up

-- A key can also get to see the open ports, and what's behind them.
ALTER TABLE lookup_keys DROP CONSTRAINT lookup_keys_groups_check, ADD CONSTRAINT lookup_keys_groups_check CHECK (groups <@ ARRAY['services', 'vulns']);

-- +goose Down
UPDATE lookup_keys SET groups = array_remove(groups, 'services') WHERE 'services' = ANY (groups);
ALTER TABLE lookup_keys DROP CONSTRAINT lookup_keys_groups_check, ADD CONSTRAINT lookup_keys_groups_check CHECK (groups <@ ARRAY['vulns']);
