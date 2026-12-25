-- +goose Up

-- What a key gets to see on top of who has an address. Nothing, unless somebody says so.
ALTER TABLE lookup_keys ADD COLUMN groups text[] NOT NULL DEFAULT '{}' CHECK (groups <@ ARRAY['vulns']);

-- +goose Down
ALTER TABLE lookup_keys DROP COLUMN groups;
