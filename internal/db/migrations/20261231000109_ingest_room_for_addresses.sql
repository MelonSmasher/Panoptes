-- New addresses of known devices are something else than new devices, and there's more room for them
-- where more devices are known.

-- +goose Up
ALTER TABLE newcomer_budgets
    -- How many devices are at home there: known for a while, and with an address in one of the ranges.
    -- For an eye, it's those of all its interfaces.
    ADD COLUMN at_home                  integer     NOT NULL DEFAULT 0 CHECK (at_home >= 0),
    -- What there was no room for, as with the devices.
    ADD COLUMN refused_addresses        bigint      NOT NULL DEFAULT 0,
    ADD COLUMN refusing_addresses_since timestamptz,
    ADD COLUMN last_refused_address_at  timestamptz,
    ADD CHECK ((refusing_addresses_since IS NULL) = (last_refused_address_at IS NULL));

-- +goose Down
ALTER TABLE newcomer_budgets DROP COLUMN last_refused_address_at, DROP COLUMN refusing_addresses_since, DROP COLUMN refused_addresses, DROP COLUMN at_home;
