-- Whole-block scanning: remember which workers support blocks (so an old worker never gets one), keep the
-- installation-wide switch (off by default), and deliver block-only stops with CheckWorker.

-- +goose Up
SET LOCAL lock_timeout = '3s';

ALTER TABLE workers
    ADD COLUMN supports_blocks boolean NOT NULL DEFAULT false;

ALTER TABLE organizations
    ADD COLUMN whole_blocks boolean NOT NULL DEFAULT false;

GRANT UPDATE (whole_blocks) ON organizations TO panoptes_app;

CREATE TABLE block_stops (
    org_id text NOT NULL REFERENCES organizations(org_id) ON DELETE CASCADE,
    stop_id text NOT NULL,
    address_space_id text NOT NULL,
    worker_id text,
    cidr cidr,
    device_id text,
    reason text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    until_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, stop_id),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces(org_id, address_space_id) ON DELETE CASCADE
);

CREATE INDEX block_stops_active_idx ON block_stops (org_id, address_space_id, until_at);

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE block_stops TO panoptes_app;

-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
            ('block_stops', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$) ON CONFLICT DO NOTHING;
    END IF;
END $do$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION note_worker_blocks(p_nkey text, p_supports boolean) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE public.workers w SET supports_blocks = p_supports
    FROM public.worker_keys k
    JOIN public.organizations o ON o.org_id = k.org_id
    WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND o.whole_blocks
        AND w.org_id = k.org_id AND w.worker_id = k.worker_id
        AND w.supports_blocks IS DISTINCT FROM p_supports
$$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION note_worker_blocks FROM PUBLIC;
GRANT EXECUTE ON FUNCTION note_worker_blocks TO panoptes_enrollment, panoptes_app;

-- worker_block_stops returns, for each address space of the worker with this nkey when whole blocks are switched on,
-- whether whole blocks are stopped for that space and which addresses/ranges must not receive blocks.
-- When organizations.whole_blocks is false, it returns no rows (callers default blocks_off to true).
-- +goose StatementBegin
CREATE FUNCTION worker_block_stops(p_nkey text) RETURNS TABLE (address_space_id text, blocks_off boolean, leave_alone cidr[])
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT a.address_space_id,
        EXISTS (
            SELECT 1 FROM public.block_stops s
            WHERE s.org_id = a.org_id AND s.address_space_id = a.address_space_id
                AND (s.worker_id IS NULL OR s.worker_id = a.worker_id)
                AND s.cidr IS NULL AND s.device_id IS NULL AND s.until_at > now()
        ) AS blocks_off,
        coalesce((
            SELECT array_agg(DISTINCT c ORDER BY c) FROM (
                SELECT s.cidr AS c FROM public.block_stops s
                WHERE s.org_id = a.org_id AND s.address_space_id = a.address_space_id
                    AND (s.worker_id IS NULL OR s.worker_id = a.worker_id)
                    AND s.cidr IS NOT NULL AND s.until_at > now()
                UNION
                SELECT b.ip::cidr AS c FROM public.block_stops s
                JOIN public.bindings b ON b.org_id = s.org_id AND b.address_space_id = s.address_space_id
                    AND b.closed_at IS NULL AND (b.device_id = s.device_id
                        OR b.device_id IN (SELECT al.old_device_id FROM public.device_aliases al WHERE al.org_id = s.org_id AND al.new_device_id = s.device_id))
                WHERE s.org_id = a.org_id AND s.address_space_id = a.address_space_id
                    AND (s.worker_id IS NULL OR s.worker_id = a.worker_id)
                    AND s.device_id IS NOT NULL AND s.until_at > now()
            ) u
        ), '{}'::cidr[]) AS leave_alone
    FROM public.worker_keys k
    JOIN public.organizations o ON o.org_id = k.org_id
    JOIN public.worker_address_spaces a ON a.org_id = k.org_id AND a.worker_id = k.worker_id
    WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND o.whole_blocks
    ORDER BY a.address_space_id
$$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION worker_block_stops FROM PUBLIC;
GRANT EXECUTE ON FUNCTION worker_block_stops TO panoptes_enrollment, panoptes_app;

-- +goose Down
SET LOCAL lock_timeout = '3s';
-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        DELETE FROM device_stores WHERE table_name = 'block_stops';
    END IF;
END $do$;
-- +goose StatementEnd
DROP FUNCTION worker_block_stops;
DROP FUNCTION note_worker_blocks;
DROP TABLE block_stops;
ALTER TABLE organizations DROP COLUMN whole_blocks;
ALTER TABLE workers DROP COLUMN supports_blocks;
