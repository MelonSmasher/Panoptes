-- Starts from: function:same_windows 9b9447397d95
-- Starts from: function:support_cycles 65ce1903ddc9
-- +goose Up
-- A version of Windows can leave more than two releases open: "11 24H2, 11 25H2, 11 26H2 or Server 2025". It's no news if one of them is left.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION same_windows(a text, b text) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT AS $$
    SELECT EXISTS (SELECT 1 FROM unnest(regexp_split_to_array(a, ', | or ')) AS x (v), unnest(regexp_split_to_array(b, ', | or ')) AS y (v)
        WHERE x.v = y.v OR starts_with(x.v, 'Server ') AND ( -- with its edition or without, but R2 is another release
            starts_with(x.v, y.v || ' ') AND NOT starts_with(x.v, y.v || ' R2') OR starts_with(y.v, x.v || ' ') AND NOT starts_with(y.v, x.v || ' R2')))
$$;
-- +goose StatementEnd
-- 26H2 is on top of 24H2, as 25H2 is, and has no LTSC edition either.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION support_cycles(os text, v text)
RETURNS TABLE(product text, cycles text[], needs_extension boolean)
LANGUAGE sql IMMUTABLE STRICT AS $$
    SELECT t.product,t.cycles,t.needs_extension FROM (VALUES
        ('windows', ARRAY[replace(lower(v),' ','-')||'-w', replace(lower(v),' ','-')||'-e'], false, os='windows' AND v ~ '^11 (21|22|23|25|26)H2$'),
        ('windows', ARRAY['10-22h2'], true, os='windows' AND v='10 22H2'),
        ('cisco-ios-xe', ARRAY[substring(v from '^[0-9]+[.][0-9]+')], false, os='ios-xe' AND v ~ '^17[.][0-9]+[.][0-9]+[a-z]?$')
    ) AS t(product, cycles, needs_extension, matches) WHERE matches
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION support_cycles(os text, v text)
RETURNS TABLE(product text, cycles text[], needs_extension boolean)
LANGUAGE sql IMMUTABLE STRICT AS $$
    SELECT t.product,t.cycles,t.needs_extension FROM (VALUES
        ('windows', ARRAY[replace(lower(v),' ','-')||'-w', replace(lower(v),' ','-')||'-e'], false, os='windows' AND v ~ '^11 (21|22|23|25)H2$'),
        ('windows', ARRAY['10-22h2'], true, os='windows' AND v='10 22H2'),
        ('cisco-ios-xe', ARRAY[substring(v from '^[0-9]+[.][0-9]+')], false, os='ios-xe' AND v ~ '^17[.][0-9]+[.][0-9]+[a-z]?$')
    ) AS t(product, cycles, needs_extension, matches) WHERE matches
$$;
CREATE OR REPLACE FUNCTION same_windows(a text, b text) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT AS $$
    SELECT EXISTS (SELECT 1 FROM unnest(string_to_array(a, ' or ')) AS x (v), unnest(string_to_array(b, ' or ')) AS y (v)
        WHERE x.v = y.v OR starts_with(x.v, 'Server ') AND ( -- with its edition or without, but R2 is another release
            starts_with(x.v, y.v || ' ') AND NOT starts_with(x.v, y.v || ' R2') OR starts_with(y.v, x.v || ' ') AND NOT starts_with(y.v, x.v || ' R2')))
$$;
-- +goose StatementEnd
