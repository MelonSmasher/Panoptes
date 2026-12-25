-- +goose Up

-- The rules by which an organization's devices are compared have an order: whoever has older ones than
-- these leaves the devices alone.
ALTER TABLE vuln_rules ALTER COLUMN rules TYPE integer USING rules::integer;

-- Tells one load of the NVD from the next. A bundle can take the place of a load that somebody is still
-- fetching pages for.
ALTER TABLE vuln_nvd_load ADD COLUMN number bigint GENERATED ALWAYS AS IDENTITY;

-- What a service said is in active_services, as it is now. Nobody writes or reads this any more, but a
-- process from before the upgrade still does.
ALTER TABLE vuln_matches ALTER COLUMN evidence SET DEFAULT '';

-- +goose Down
ALTER TABLE vuln_matches ALTER COLUMN evidence DROP DEFAULT;
ALTER TABLE vuln_nvd_load DROP COLUMN number;
ALTER TABLE vuln_rules ALTER COLUMN rules TYPE text;
