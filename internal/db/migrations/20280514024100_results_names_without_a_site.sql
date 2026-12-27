-- A proxy with a wildcard certificate answers for every name, mostly with an error. Such a name leads there, but it's no site.

-- +goose Up
ALTER TABLE web_sites ADD COLUMN like_unknown boolean NOT NULL DEFAULT false; -- it gets what a name gets that nobody has

-- +goose Down
ALTER TABLE web_sites DROP COLUMN like_unknown;
