-- Starts from: function:same_windows 727e6038c904
-- Starts from: function:support_cycles fcde809c4654
-- +goose Up
-- A directory knows the edition of a Windows, too: "11 24H2 Enterprise". Each has a date of its own for the end of its support, and an LTSC a much
-- later one, which nobody can tell by the build.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION support_cycles(os text, v text)
RETURNS TABLE(product text, cycles text[], needs_extension boolean)
LANGUAGE sql IMMUTABLE STRICT AS $$
    -- "11 22H2 or 11 23H2" can be either of them, and has no date.
    SELECT 'windows', c.cycles, c.release = '10 22H2' FROM (
        SELECT x.release, CASE
            -- Every edition ends on the same day, and none of these is an LTSC.
            WHEN x.release IN ('10 1511', '10 1903', '10 2004', '10 21H1', '10 22H2') THEN ARRAY[x.cycle]
            WHEN x.edition ~ 'LTS[BC]' THEN ARRAY[x.cycle || CASE WHEN x.edition ~ '^IoT' THEN '-iot-lts' ELSE '-e-lts' END]
            WHEN x.edition ~ '^(IoT )?(Enterprise|Education)' THEN ARRAY[x.cycle || '-e']
            WHEN x.edition ~ '^(Home|Pro)' THEN ARRAY[x.cycle || '-w']
            -- Without an edition, it's one of two, unless it can be an LTSC as well.
            WHEN x.release ~ '^11 (21|22|23|25|26)H2$' THEN ARRAY[x.cycle || '-w', x.cycle || '-e'] END AS cycles
        FROM (SELECT m[1] AS release, replace(lower(m[1]), ' ', '-') AS cycle, coalesce(m[2], '') AS edition
            FROM regexp_match(v, '^(1[01] (?:[0-9]{2}H[12]|[0-9]{4}))(?: (.+))?$') m WHERE os = 'windows' AND v !~ '(, | or )' AND m IS NOT NULL) x) c
    WHERE c.cycles IS NOT NULL
    UNION ALL
    SELECT 'cisco-ios-xe', ARRAY[substring(v from '^[0-9]+[.][0-9]+')], false WHERE os = 'ios-xe' AND v ~ '^17[.][0-9]+[.][0-9]+[a-z]?$'
$$;
CREATE OR REPLACE FUNCTION same_windows(a text, b text) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT AS $$
    SELECT EXISTS (SELECT 1 FROM unnest(regexp_split_to_array(a, ', | or ')) AS x (v), unnest(regexp_split_to_array(b, ', | or ')) AS y (v)
        WHERE x.v = y.v -- or one has its edition behind it. But R2 is another release, and so is 22H2 behind a bare 10, which was the first one
            OR starts_with(x.v, y.v || ' ') AND substr(x.v, length(y.v) + 2) !~ '^(R2|[0-9])' OR starts_with(y.v, x.v || ' ') AND substr(y.v, length(x.v) + 2) !~ '^(R2|[0-9])')
$$;
-- +goose StatementEnd

-- +goose Down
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
CREATE OR REPLACE FUNCTION same_windows(a text, b text) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT AS $$
    SELECT EXISTS (SELECT 1 FROM unnest(regexp_split_to_array(a, ', | or ')) AS x (v), unnest(regexp_split_to_array(b, ', | or ')) AS y (v)
        WHERE x.v = y.v OR starts_with(x.v, 'Server ') AND ( -- with its edition or without, but R2 is another release
            starts_with(x.v, y.v || ' ') AND NOT starts_with(x.v, y.v || ' R2') OR starts_with(y.v, x.v || ' ') AND NOT starts_with(y.v, x.v || ' R2')))
$$;
-- +goose StatementEnd
