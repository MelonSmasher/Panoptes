-- +goose Up
ALTER TABLE restores ADD COLUMN replay_id uuid, ADD COLUMN replayed_at timestamptz;
ALTER TABLE deleted_devices ADD COLUMN deletion_id uuid NOT NULL DEFAULT gen_random_uuid();
CREATE UNIQUE INDEX deletion_identity ON deleted_devices (org_id, deletion_id);
-- An upsert for a later deletion is a new decision even with the same ID.
-- +goose StatementBegin
CREATE FUNCTION public.new_deletion() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.deletion_id := gen_random_uuid();
    NEW.recorded_at := NULL;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER new_deletion BEFORE UPDATE OF how ON deleted_devices FOR EACH ROW EXECUTE FUNCTION public.new_deletion();

-- +goose Down
DROP TRIGGER new_deletion ON deleted_devices;
DROP FUNCTION public.new_deletion();
ALTER TABLE deleted_devices DROP COLUMN deletion_id;
ALTER TABLE restores DROP COLUMN replay_id, DROP COLUMN replayed_at;
