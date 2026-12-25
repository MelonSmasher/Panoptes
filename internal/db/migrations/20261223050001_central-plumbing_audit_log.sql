-- +goose Up

-- Who changed what in the settings and in the inventory, and who signed in, or tried to. The application
-- adds a row in the transaction of the change. It can't change or remove any, not even by letting old
-- partitions go: see maintain_partitions below.
--
-- Everything here is short: IDs, names, numbers and choices. No secrets, and no long texts.
CREATE TABLE audit_log (
    org_id      text        NOT NULL,
    entry_id    text        NOT NULL,
    at          timestamptz NOT NULL,
    -- user: somebody who's signed in. host: a command on the server. nobody: it isn't known who it was,
    -- because they couldn't sign in.
    actor_kind  text        NOT NULL CHECK (actor_kind IN ('user', 'host', 'nobody')),
    -- Of the user. There's no foreign key, because a row stays whatever becomes of them.
    actor_id    text        NOT NULL DEFAULT '',
    client      text        NOT NULL DEFAULT '' CHECK (char_length(client) <= 100), -- the address it came from
    action      text        NOT NULL CHECK (action ~ '^[a-z_]+([.][a-z_]+)+$'), -- such as user.disabled
    -- What it was done to, by its name at the time.
    object_kind text        NOT NULL DEFAULT '',
    object_id   text        NOT NULL DEFAULT '' CHECK (char_length(object_id) <= 200),
    object_name text        NOT NULL DEFAULT '' CHECK (char_length(object_name) <= 200),
    -- What was different then: {"role": ["member", "admin"]}
    details     jsonb       NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(details) = 'object' AND octet_length(details::text) <= 8000),
    PRIMARY KEY (org_id, entry_id, at),
    CHECK ((actor_kind = 'user') = (actor_id <> ''))
) PARTITION BY RANGE (at);
CREATE INDEX audit_log_time ON audit_log (org_id, at);
CREATE INDEX audit_log_actor ON audit_log (org_id, actor_id, at);
CREATE INDEX audit_log_object ON audit_log (org_id, object_kind, object_id, at);
CREATE TABLE audit_log_default PARTITION OF audit_log DEFAULT;

GRANT SELECT, INSERT ON audit_log TO panoptes_app;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION maintain_partitions(parent text, step text, keep interval) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp SET timezone = 'UTC' SET lock_timeout = '3s'
AS $$
DECLARE
    root     oid;
    key      name;
    width    interval;
    ahead    integer;
    suffix   text;
    lo       timestamptz;
    hi       timestamptz;
    child    text;
    changed  integer := 0;
BEGIN
    SELECT c.oid, a.attname INTO root, key
    FROM pg_class c
    JOIN pg_partitioned_table p ON p.partrelid = c.oid AND p.partstrat = 'r' AND p.partnatts = 1 AND p.partdefid <> 0
    JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = p.partattrs[0] AND a.atttypid = 'timestamptz'::regtype
    WHERE c.relnamespace = 'public'::regnamespace AND c.relname = parent
        AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user);
    IF root IS NULL THEN
        RAISE EXCEPTION 'maintain_partitions: % is not a table it can work on', parent;
    END IF;
    CASE step
        WHEN 'day' THEN width := '1 day'; ahead := 7; suffix := 'YYYYMMDD';
        WHEN 'month' THEN width := '1 month'; ahead := 2; suffix := 'YYYYMM';
        ELSE RAISE EXCEPTION 'maintain_partitions: step is day or month, not %', step;
    END CASE;
    -- A mistake here would throw history away.
    IF keep IS NULL OR keep < '7 days' THEN
        RAISE EXCEPTION 'maintain_partitions: keep at least 7 days, not %', keep;
    END IF;
    -- The application calls this, and mustn't be able to clear the log of what was done with it. A month
    -- can have 28 days, so this compares the days that they lead to.
    IF parent = 'audit_log' AND (step <> 'month' OR now() - keep > now() - interval '2 years') THEN
        RAISE EXCEPTION 'maintain_partitions: % is kept for at least 2 years, by month', parent;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('maintain_partitions ' || parent, 0));

    FOR n IN 0..ahead LOOP
        lo := date_trunc(step, now()) + n * width;
        hi := lo + width;
        child := parent || '_p' || to_char(lo, suffix);
        CONTINUE WHEN to_regclass(format('public.%I', child)) IS NOT NULL;
        -- The parent first, and with it every partition. A query that already has the list of
        -- partitions, and waits for the default one, would miss the rows that move.
        EXECUTE format('LOCK TABLE public.%I IN ACCESS EXCLUSIVE MODE', parent);
        EXECUTE format('CREATE TABLE public.%I (LIKE public.%I INCLUDING ALL)', child, parent);
        EXECUTE format('WITH moved AS (DELETE FROM public.%I WHERE %I >= %L AND %I < %L RETURNING *) INSERT INTO public.%I SELECT * FROM moved',
            parent || '_default', key, lo, key, hi, child);
        EXECUTE format('ALTER TABLE public.%I ATTACH PARTITION public.%I FOR VALUES FROM (%L) TO (%L)', parent, child, lo, hi);
        changed := changed + 1;
    END LOOP;

    FOR child IN
        SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
        WHERE i.inhparent = root AND starts_with(c.relname, parent || '_p')
            AND substr(c.relname, length(parent) + 3) ~ '^[0-9]+$'
    LOOP
        IF to_timestamp(substr(child, length(parent) + 3), suffix) + width <= now() - keep THEN
            EXECUTE format('DROP TABLE public.%I', child);
            changed := changed + 1;
        END IF;
    END LOOP;
    EXECUTE format('DELETE FROM public.%I WHERE %I < %L', parent || '_default', key, now() - keep);
    RETURN changed;
END
$$;
-- +goose StatementEnd

-- +goose Down
-- maintain_partitions stays as it is. What's different about it is only for this table.
DROP TABLE audit_log;
