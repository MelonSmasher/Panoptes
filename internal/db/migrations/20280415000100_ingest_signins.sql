-- +goose Up
CREATE TABLE signin_servers (
    org_id text NOT NULL REFERENCES organizations,
    server_id text NOT NULL,
    name text NOT NULL,
    key_hash text UNIQUE,
    limited_at timestamptz,
    clock_ahead_at timestamptz,
    day_rows integer NOT NULL DEFAULT 0,
    hint_rows integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    heard timestamptz,
    oldest timestamptz,
    received bigint NOT NULL DEFAULT 0,
    refused bigint NOT NULL DEFAULT 0,
    stored bigint NOT NULL DEFAULT 0,
    budget_day date,
    new_people integer NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id,server_id),
    UNIQUE (org_id,name)
);
CREATE TABLE signin_gaps (
    org_id text NOT NULL, server_id text NOT NULL,
    since timestamptz NOT NULL, until_at timestamptz NOT NULL,
    PRIMARY KEY (org_id,server_id,since,until_at),
    FOREIGN KEY (org_id,server_id) REFERENCES signin_servers ON DELETE CASCADE
);
-- A sliding minute, including malformed records and retries.
CREATE TABLE signin_posts (
    org_id text NOT NULL, server_id text NOT NULL,
    posted timestamptz NOT NULL, records integer NOT NULL, hints integer NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id,server_id,posted),
    FOREIGN KEY (org_id,server_id) REFERENCES signin_servers ON DELETE CASCADE
);

-- Windows can reuse numbers after a clear. Keep the full 100 ns timestamp.
CREATE TABLE signin_receipts (
    org_id text NOT NULL, server_id text NOT NULL,
    number bigint NOT NULL, ticks bigint NOT NULL,
    PRIMARY KEY(org_id,server_id,number,ticks),
    FOREIGN KEY (org_id,server_id) REFERENCES signin_servers ON DELETE CASCADE
 ) PARTITION BY RANGE(ticks);

-- The version before has no receipt table. Rotation drops only expired partitions created here.
-- Use the database clock only. Callers cannot choose what to discard.
-- Keep every UTC day intersecting the seven-day replay window, and
-- prepare the next two days before the first post after midnight.
-- +goose StatementBegin
CREATE FUNCTION public.rotate_signin_receipts() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp SET timezone = 'UTC' SET lock_timeout = '3s'
AS $$
DECLARE
    child text;
    lo bigint;
    first_day date := current_date - 7;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('rotate_signin_receipts',0));
    FOR n IN 0..9 LOOP
        child := 'signin_receipts_p' || to_char(first_day+n,'YYYYMMDD');
        CONTINUE WHEN to_regclass(format('public.%I',child)) IS NOT NULL;
        lo := (first_day+n - date '1970-01-01')::bigint * 864000000000;
        EXECUTE format('CREATE TABLE public.%I PARTITION OF public.signin_receipts FOR VALUES FROM (%s) TO (%s)',child,lo,lo+864000000000);
    END LOOP;
    FOR child IN
        SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid
        WHERE i.inhparent='public.signin_receipts'::regclass
          AND c.relnamespace='public'::regnamespace AND c.relname ~ '^signin_receipts_p[0-9]{8}$'
          AND c.relname::text COLLATE "C" < 'signin_receipts_p' || to_char(first_day,'YYYYMMDD')
        ORDER BY c.relname LIMIT 10
    LOOP
        EXECUTE format('DROP TABLE public.%I',child);
    END LOOP;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.rotate_signin_receipts() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rotate_signin_receipts() TO panoptes_app;
SELECT public.rotate_signin_receipts();
CREATE TABLE signin_waiting (
    org_id text NOT NULL, server_id text NOT NULL, mac macaddr NOT NULL,
    expires timestamptz NOT NULL, number bigint NOT NULL, ticks bigint NOT NULL, record jsonb NOT NULL,
    PRIMARY KEY(org_id,server_id,mac,number,ticks),
    FOREIGN KEY (org_id,server_id) REFERENCES signin_servers ON DELETE CASCADE
);
CREATE INDEX signin_waiting_age ON signin_waiting(expires);
CREATE TABLE signin_days (
    org_id text NOT NULL, server_id text NOT NULL, mac macaddr NOT NULL,
    kind text NOT NULL, identity_key text NOT NULL, policy text NOT NULL, day date NOT NULL,
    first_at timestamptz NOT NULL, last_at timestamptz NOT NULL, total bigint NOT NULL,
    number bigint NOT NULL, ticks bigint NOT NULL, account text NOT NULL,
    nas text NOT NULL, nas_address text NOT NULL, port text NOT NULL,
    authentication text NOT NULL, provider text NOT NULL, uncertain boolean NOT NULL DEFAULT false,
    PRIMARY KEY(org_id,server_id,mac,kind,identity_key,policy,day),
    FOREIGN KEY (org_id,server_id) REFERENCES signin_servers ON DELETE CASCADE
);
CREATE INDEX signin_days_person ON signin_days(org_id,server_id,identity_key) WHERE kind='person';
CREATE INDEX signin_days_device ON signin_days(org_id,mac,last_at DESC);
CREATE INDEX signin_days_age ON signin_days(last_at);
CREATE VIEW signin_status AS
 SELECT org_id,server_id,name,heard,oldest,received,stored,refused,limited_at,clock_ahead_at,key_hash IS NULL AS revoked,
        key_hash IS NOT NULL AND coalesce(heard,created_at) <= now()-interval '10 minutes' AS silent
 FROM signin_servers;
GRANT SELECT ON signin_status TO panoptes_app;
GRANT SELECT,INSERT,UPDATE,DELETE ON signin_servers,signin_posts,signin_gaps,signin_receipts,signin_waiting,signin_days TO panoptes_app;
INSERT INTO device_stores(table_name,fate,place,condition,changes) VALUES
 ('signin_waiting','goes',0,'t.mac IN (SELECT mac FROM macs)',''),
 ('signin_days','goes',0,'t.mac IN (SELECT mac FROM macs)','');

-- +goose Down
DELETE FROM device_stores WHERE table_name IN ('signin_days','signin_waiting');
DROP FUNCTION public.rotate_signin_receipts();
DROP VIEW signin_status;
DROP TABLE signin_days,signin_waiting,signin_receipts,signin_posts,signin_gaps,signin_servers;
