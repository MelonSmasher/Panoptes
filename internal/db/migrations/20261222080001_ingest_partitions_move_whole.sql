-- maintain_partitions moved rows out of the default partition while a query could be waiting
-- for that one alone. Such a query then ran without the new partition, and without the rows.

-- +goose Up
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
    PERFORM pg_advisory_xact_lock(hashtextextended('maintain_partitions ' || parent, 0));

    FOR n IN 0..ahead LOOP
        lo := date_trunc(step, now()) + n * width;
        hi := lo + width;
        child := parent || '_p' || to_char(lo, suffix);
        CONTINUE WHEN to_regclass(format('public.%I', child)) IS NOT NULL;
        -- Attaching a table takes a weaker lock on the parent than creating a partition does.
        EXECUTE format('LOCK TABLE public.%I IN ACCESS EXCLUSIVE MODE', parent || '_default');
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
