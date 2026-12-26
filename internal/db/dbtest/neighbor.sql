-- Gives the organization "acme" in a test's database a neighbor: whatever is written for one is written for the
-- other too, by triggers. See neighbor.go.
CREATE SCHEMA neighbor;
CREATE SCHEMA seen;

-- What the neighbor's rows say instead. neighbor.kind is one of the kinds in neighbor.go.
CREATE FUNCTION neighbor.kind() RETURNS text LANGUAGE sql STABLE AS $$ SELECT current_setting('neighbor.kind', true) $$;
CREATE FUNCTION neighbor.id(id text) RETURNS text LANGUAGE sql STABLE AS $$ SELECT CASE WHEN id = '' OR neighbor.kind() IN ('same', 'double') THEN id ELSE 'n' || id END $$;
CREATE FUNCTION neighbor.ids(ids text[]) RETURNS text[] LANGUAGE sql STABLE AS $$ SELECT CASE WHEN ids IS NOT NULL THEN ARRAY(SELECT neighbor.id(i) FROM unnest(ids) WITH ORDINALITY u(i, n) ORDER BY n) END $$;
CREATE FUNCTION neighbor.other(value text) RETURNS text LANGUAGE sql STABLE AS $$ SELECT CASE WHEN neighbor.kind() IN ('other', 'double') THEN 'x' || value ELSE value END $$;
CREATE FUNCTION neighbor.other(value bigint) RETURNS bigint LANGUAGE sql STABLE AS $$ SELECT CASE WHEN neighbor.kind() IN ('other', 'double') THEN value + 1 ELSE value END $$;
CREATE FUNCTION neighbor.other(value boolean) RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT CASE WHEN neighbor.kind() IN ('other', 'double') THEN NOT value ELSE value END $$;
CREATE FUNCTION neighbor.other(value timestamptz) RETURNS timestamptz LANGUAGE sql STABLE AS $$ SELECT CASE WHEN neighbor.kind() IN ('other', 'double') THEN value + interval '7 minutes' ELSE value END $$;
-- What only one organization can have is never the same.
CREATE FUNCTION neighbor.only(value text) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT CASE WHEN value ~ '^U[A-Z2-7]{55}$' OR value ~ '^X[A-Z2-7]{55}$' THEN left(value, 1) || translate(substr(value, 2), 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 'QRSTUVWXYZ234567ABCDEFGHIJKLMNOP') ELSE value || '2' END $$;
CREATE FUNCTION neighbor.only(value bytea) RETURNS bytea LANGUAGE sql IMMUTABLE AS $$ SELECT sha256(value) $$;

DO $do$
DECLARE
    t record;
    c record;
    cols text;
    vals text;
    sets text;
    theirs text;
    same text;
    numbered boolean;
    other_key int2[];
    v text;
    key_columns int2[];
    unique_columns int2[];
    global_columns int2[];
    checked int2[];
BEGIN
    FOR t IN
        SELECT r.oid, r.relname FROM pg_class r
        WHERE r.relnamespace = 'public'::regnamespace AND r.relkind IN ('r', 'p') AND NOT r.relispartition
            AND EXISTS (SELECT FROM pg_attribute a WHERE a.attrelid = r.oid AND a.attname = 'org_id' AND NOT a.attisdropped)
    LOOP
        EXECUTE format('CREATE VIEW seen.%I AS SELECT * FROM public.%I WHERE org_id <> ''neighbor''', t.relname, t.relname);
        SELECT i.indkey::int2[] INTO key_columns FROM pg_index i WHERE i.indrelid = t.oid AND i.indisprimary;
        -- Its key can be a number that the database gives it, so the neighbor's row has another one. Then it's found by what else is unique.
        -- A number that isn't the key is only one more column.
        numbered := EXISTS (SELECT FROM pg_attribute a WHERE a.attrelid = t.oid AND a.attidentity <> '' AND a.attnum = ANY (key_columns));
        other_key := NULL;
        IF numbered THEN
            SELECT i.indkey::int2[] INTO other_key FROM pg_index i WHERE i.indrelid = t.oid AND i.indisunique AND i.indpred IS NULL AND i.indexprs IS NULL
                AND NOT EXISTS (SELECT FROM pg_attribute a WHERE a.attrelid = t.oid AND a.attidentity <> '' AND a.attnum = ANY (i.indkey::int2[]))
                ORDER BY i.indexrelid LIMIT 1;
            key_columns := coalesce(other_key, key_columns);
        END IF;
        SELECT coalesce(array_agg(k), '{}') INTO unique_columns FROM pg_index i, unnest(i.indkey::int2[]) k WHERE i.indrelid = t.oid AND i.indisunique;
        SELECT coalesce(array_agg(k), '{}') INTO global_columns FROM pg_index i, unnest(i.indkey::int2[]) k
            WHERE i.indrelid = t.oid AND i.indisunique AND NOT EXISTS (SELECT FROM pg_attribute a WHERE a.attrelid = t.oid AND a.attname = 'org_id' AND a.attnum = ANY (i.indkey::int2[]));
        IF t.relname = 'users' THEN
            global_columns := global_columns || (SELECT attnum FROM pg_attribute WHERE attrelid = t.oid AND attname = 'username');
        END IF;
        SELECT coalesce(array_agg(k), '{}') INTO checked FROM pg_constraint x, unnest(x.conkey) k WHERE x.conrelid = t.oid AND x.contype = 'c';
        checked := checked || (SELECT coalesce(array_agg(a.attnum), '{}') FROM pg_attribute a JOIN pg_index i ON i.indrelid = a.attrelid
            WHERE a.attrelid = t.oid AND a.attnum > 0 AND i.indisunique AND pg_get_expr(i.indpred, i.indrelid) ~ ('\m' || a.attname || '\M'));
        cols := ''; vals := ''; sets := ''; theirs := ''; same := '';
        FOR c IN SELECT a.attnum, a.attname, a.atttypid::regtype::text AS type, a.attidentity, a.attgenerated FROM pg_attribute a WHERE a.attrelid = t.oid AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum LOOP
            CONTINUE WHEN c.attidentity <> '' OR c.attgenerated <> ''; -- the database fills these in
            v := format('row_f.%I', c.attname);
            v := CASE
                WHEN c.attname = 'org_id' THEN quote_literal('neighbor')
                WHEN c.attnum = ANY (global_columns) AND c.type IN ('text', 'bytea') THEN format('neighbor.only(%s)', v)
                WHEN c.type = 'text' AND (c.attname LIKE '%\_id' OR c.attname = 'merged_into') THEN format('neighbor.id(%s)', v)
                WHEN c.type = 'text[]' AND c.attname LIKE '%\_ids' THEN format('neighbor.ids(%s)', v)
                WHEN c.type = 'timestamp with time zone' THEN format('neighbor.other(%s)', v)
                WHEN c.attnum = ANY (unique_columns) OR c.attnum = ANY (checked) THEN v
                WHEN c.type IN ('text', 'boolean') THEN format('neighbor.other(%s)', v)
                WHEN c.type IN ('integer', 'smallint', 'bigint') THEN format('neighbor.other(%s::bigint)::%s', v, c.type)
                ELSE v END;
            cols := cols || format(', %I', c.attname);
            vals := vals || ', ' || v;
            sets := sets || format(', %I = %s', c.attname, v);
            IF c.attnum = ANY (key_columns) THEN
                theirs := theirs || format(' AND row_n.%I = %s', c.attname, v);
                same := same || format(' AND row_n.%1$I = row_f.%1$I', c.attname);
            END IF;
        END LOOP;
        cols := substr(cols, 3); vals := substr(vals, 3); sets := substr(sets, 3);
        IF numbered AND other_key IS NULL THEN -- nothing else is unique, as in the outbox: its messages have an ID, though
            theirs := ' AND row_n.org_id = ''neighbor'' AND row_n.id = neighbor.id(row_f.id)';
            same := ' AND row_n.org_id = row_f.org_id AND row_n.id = row_f.id';
            vals := replace(vals, 'neighbor.other(row_f.id)', 'neighbor.id(row_f.id)');
            sets := replace(sets, 'neighbor.other(row_f.id)', 'neighbor.id(row_f.id)');
        END IF;

        -- As a replica, no other triggers and foreign keys see to it, so the neighbor gets each row once.
        EXECUTE format($fn$
            CREATE FUNCTION neighbor.%1$I() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET session_replication_role = replica AS $body$
            DECLARE
                common text[] := string_to_array(current_setting('neighbor.common', true), ',');
                ours public.%1$I[];
            BEGIN
                IF coalesce(neighbor.kind(), '') = '' OR TG_TABLE_NAME = 'organizations' OR '-' || TG_TABLE_NAME = ANY (common) THEN
                    RETURN NULL;
                END IF;
                IF TG_OP <> 'INSERT' AND TG_TABLE_NAME <> ALL (common) THEN
                    IF EXISTS (SELECT FROM gone row_f WHERE row_f.org_id = 'neighbor') THEN
                        RAISE EXCEPTION 'this changes %% of another organization: %%', TG_TABLE_NAME, (SELECT to_jsonb(row_f) FROM gone row_f WHERE row_f.org_id = 'neighbor' LIMIT 1);
                    END IF;
                END IF;
                IF TG_OP <> 'DELETE' AND TG_TABLE_NAME <> ALL (common) THEN
                    IF EXISTS (SELECT FROM fresh row_f WHERE row_f.org_id = 'neighbor') THEN
                        RAISE EXCEPTION 'this writes %% for another organization: %%', TG_TABLE_NAME, (SELECT to_jsonb(row_f) FROM fresh row_f WHERE row_f.org_id = 'neighbor' LIMIT 1);
                    END IF;
                END IF;
                IF TG_OP = 'INSERT' THEN
                    -- Another trigger may have changed them since.
                    SELECT array_agg(row_n) INTO ours FROM public.%1$I row_n JOIN fresh row_f ON row_f.org_id = 'acme'%7$s;
                    IF ours IS NULL THEN
                        RETURN NULL;
                    END IF;
                    IF NOT %8$L::boolean THEN
                        DELETE FROM public.%1$I row_n USING fresh row_f WHERE row_f.org_id = 'acme'%7$s;
                    END IF;
                    IF neighbor.kind() = 'first' OR TG_TABLE_NAME = ANY (common) THEN
                        INSERT INTO public.%1$I (%2$s) SELECT %3$s FROM unnest(ours) row_f ON CONFLICT DO NOTHING;
                    ELSE
                        INSERT INTO public.%1$I (%2$s) SELECT %3$s FROM unnest(ours) row_f;
                    END IF;
                    -- Ours come after the neighbor's, so whoever takes the first one that they find doesn't get the right one by chance.
                    IF NOT %8$L::boolean THEN
                        INSERT INTO public.%1$I (%2$s) SELECT %2$s FROM unnest(ours) row_f;
                    END IF;
                ELSIF neighbor.kind() = 'first' THEN
                    RETURN NULL;
                ELSIF TG_OP = 'DELETE' THEN
                    DELETE FROM public.%1$I row_n USING gone row_f WHERE row_f.org_id = 'acme'%5$s;
                ELSE
                    DELETE FROM public.%1$I row_n USING gone row_f WHERE row_f.org_id = 'acme'%5$s AND NOT EXISTS (SELECT FROM fresh row_n WHERE true%7$s);
                    UPDATE public.%1$I row_n SET %4$s FROM fresh row_f WHERE row_f.org_id = 'acme'%5$s;
                    INSERT INTO public.%1$I (%2$s) SELECT %3$s FROM fresh row_f WHERE row_f.org_id = 'acme' AND NOT EXISTS (SELECT FROM gone row_n WHERE true%7$s) ON CONFLICT DO NOTHING;
                END IF;
                RETURN NULL;
            END
            $body$ $fn$, t.relname, cols, vals, sets, theirs, NULL, same, numbered);
        EXECUTE format('CREATE TRIGGER neighbor_insert AFTER INSERT ON public.%1$I REFERENCING NEW TABLE AS fresh FOR EACH STATEMENT EXECUTE FUNCTION neighbor.%1$I()', t.relname);
        EXECUTE format('CREATE TRIGGER neighbor_update AFTER UPDATE ON public.%1$I REFERENCING OLD TABLE AS gone NEW TABLE AS fresh FOR EACH STATEMENT EXECUTE FUNCTION neighbor.%1$I()', t.relname);
        EXECUTE format('CREATE TRIGGER neighbor_delete AFTER DELETE ON public.%1$I REFERENCING OLD TABLE AS gone FOR EACH STATEMENT EXECUTE FUNCTION neighbor.%1$I()', t.relname);
    END LOOP;
    FOR t IN
        SELECT r.relname FROM pg_class r WHERE r.relnamespace = 'public'::regnamespace AND r.relkind = 'v'
            AND EXISTS (SELECT FROM pg_attribute a WHERE a.attrelid = r.oid AND a.attname = 'org_id')
    LOOP
        EXECUTE format('CREATE VIEW seen.%1$I AS SELECT * FROM public.%1$I WHERE org_id <> ''neighbor''', t.relname);
    END LOOP;
END
$do$;
GRANT USAGE ON SCHEMA neighbor, seen TO PUBLIC;
GRANT ALL ON ALL TABLES IN SCHEMA seen TO PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA neighbor TO PUBLIC;
