-- +goose Up
-- Starts from: function:is_parted 680c2c08eecb
-- Starts from: function:would_return 04770e177151
-- would_return sees an undone merge while its decision exists. Removing one
-- side also removes that decision. An older backup can still have both sides
-- together. Preserve that risk without keeping the deleted side's ID.
-- +goose StatementBegin
CREATE FUNCTION remember_undone_merge() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    -- delete_device records every part in deleted_devices before deleting
    -- decisions. Skip the entire group, even if its devices still exist.
    INSERT INTO public.parted_devices (org_id, device_id, other_device_id)
        SELECT d.org_id, d.device_id, '-undone'
        FROM public.devices d
        WHERE d.org_id = OLD.org_id AND d.device_id IN (OLD.device_id, OLD.other_device_id)
          AND NOT EXISTS (SELECT 1 FROM public.deleted_devices x
                          WHERE x.org_id = d.org_id AND x.device_id = d.device_id)
        ON CONFLICT DO NOTHING;
    RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER remember_undone_merge AFTER DELETE ON device_decisions
    FOR EACH ROW WHEN (OLD.kind = 'merge' AND OLD.undone_at IS NOT NULL)
    EXECUTE FUNCTION remember_undone_merge();

-- An undone merge affects the warning only. Keep the ID in the journal
-- so a backup with both IDs deleted can still be replayed.
CREATE OR REPLACE FUNCTION is_parted(p_org text, p_parts text[]) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT EXISTS (SELECT 1 FROM parted_devices p WHERE p.org_id = p_org AND p.device_id = ANY (p_parts) AND p.other_device_id <> '-undone' AND p.other_device_id <> ALL (p_parts)) $$;

-- Whether a restore can bring these devices back though somebody has deleted them, because a backup can have one of them as one with
-- a device that stays. After a merge that was undone, that only goes for backups from in between, and those can be told. And after a
-- restore, there can be backups that are newer than the one that was restored. What happened to a device until then is only known
-- there.
CREATE OR REPLACE FUNCTION would_return(p_org text, p_parts text[]) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT is_parted(p_org, p_parts)
        OR EXISTS (SELECT 1 FROM parted_devices p WHERE p.org_id = p_org AND p.device_id = ANY (p_parts) AND p.other_device_id = '-undone')
        OR EXISTS (SELECT 1 FROM device_decisions d WHERE d.org_id = p_org AND d.kind = 'merge' AND d.undone_at IS NOT NULL
        AND (d.device_id = ANY (p_parts)) <> (d.other_device_id = ANY (p_parts)))
        OR EXISTS (SELECT 1 FROM devices x JOIN restores r ON r.org_id = x.org_id AND x.first_seen <= r.restored_at WHERE x.org_id = p_org AND x.device_id = ANY (p_parts))
$$;

-- +goose Down
DROP TRIGGER remember_undone_merge ON device_decisions;
DROP FUNCTION remember_undone_merge();
DELETE FROM parted_devices WHERE other_device_id = '-undone';

CREATE OR REPLACE FUNCTION is_parted(p_org text, p_parts text[]) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT EXISTS (SELECT 1 FROM parted_devices p WHERE p.org_id = p_org AND p.device_id = ANY (p_parts) AND p.other_device_id <> ALL (p_parts)) $$;

-- Whether a restore can bring these devices back though somebody has deleted them, because a backup can have one of them as one with
-- a device that stays. After a merge that was undone, that only goes for backups from in between, and those can be told. And after a
-- restore, there can be backups that are newer than the one that was restored. What happened to a device until then is only known
-- there.
CREATE OR REPLACE FUNCTION would_return(p_org text, p_parts text[]) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT is_parted(p_org, p_parts) OR EXISTS (SELECT 1 FROM device_decisions d WHERE d.org_id = p_org AND d.kind = 'merge' AND d.undone_at IS NOT NULL
        AND (d.device_id = ANY (p_parts)) <> (d.other_device_id = ANY (p_parts)))
        OR EXISTS (SELECT 1 FROM devices x JOIN restores r ON r.org_id = x.org_id AND x.first_seen <= r.restored_at WHERE x.org_id = p_org AND x.device_id = ANY (p_parts))
$$;
