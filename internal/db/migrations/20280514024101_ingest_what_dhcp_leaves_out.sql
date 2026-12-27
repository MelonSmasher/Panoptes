-- +goose Up

-- What it takes to say which addresses a DHCP server gives out in a network: those from the first to the last, without the ones that
-- it leaves out, and with those that it sets aside for somebody.
ALTER TABLE dhcp_scopes
    -- NULL: the server hasn't said. Then it may give out all of them.
    ADD COLUMN excluded_firsts inet[],
    ADD COLUMN excluded_lasts  inet[],
    -- Whoever they're for, known or not.
    ADD COLUMN kept            inet[],
    -- When it last said all of this together, in a whole list in which nothing about this network was missing. NULL: it never has, its last
    -- list didn't, or something has changed since.
    ADD COLUMN complete_at     timestamptz,
    ADD CONSTRAINT dhcp_scopes_excluded CHECK (cardinality(excluded_firsts) IS NOT DISTINCT FROM cardinality(excluded_lasts)),
    ADD CONSTRAINT dhcp_scopes_complete CHECK (complete_at IS NULL OR kept IS NOT NULL);

-- Whoever changes a part of it hasn't said the rest. That's so for the first part of a list, and for an older version that still runs beside
-- this one during an update and doesn't know of these columns.
-- +goose StatementBegin
CREATE FUNCTION dhcp_scope_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.complete_at IS NOT DISTINCT FROM OLD.complete_at
        AND (NEW.first_ip, NEW.last_ip, NEW.active, NEW.paired, NEW.excluded_firsts, NEW.excluded_lasts, NEW.kept, NEW.reserved)
            IS DISTINCT FROM (OLD.first_ip, OLD.last_ip, OLD.active, OLD.paired, OLD.excluded_firsts, OLD.excluded_lasts, OLD.kept, OLD.reserved) THEN
        NEW.complete_at := NULL;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER dhcp_scope_changed BEFORE UPDATE ON dhcp_scopes FOR EACH ROW EXECUTE FUNCTION dhcp_scope_changed();

-- Until all parts of a list are there: which addresses a part says are set aside, and which networks it describes. NULL: nobody knows, because
-- an older version has taken it in.
ALTER TABLE lease_parts
    ADD COLUMN kept      inet[],
    ADD COLUMN described cidr[];

-- +goose Down
ALTER TABLE lease_parts DROP COLUMN kept, DROP COLUMN described;
DROP TRIGGER dhcp_scope_changed ON dhcp_scopes;
DROP FUNCTION dhcp_scope_changed();
ALTER TABLE dhcp_scopes DROP COLUMN excluded_firsts, DROP COLUMN excluded_lasts, DROP COLUMN kept, DROP COLUMN complete_at;
