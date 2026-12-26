-- +goose Up

-- What people were told about old devices that are deleted by themselves, and when that was done last. Nothing goes before people have
-- had a week to look: see internal/ingest/deletion/notice.go.
CREATE TABLE deletion_state (
    org_id       text        PRIMARY KEY REFERENCES organizations,
    -- When people were told that old devices go from a week later on. NULL: they weren't, or it doesn't hold any more.
    announced_at timestamptz,
    -- The last run, and how many it deleted.
    ran_at       timestamptz,
    ran_deleted  integer     NOT NULL DEFAULT 0,
    -- The last day, in UTC, of which people were told how many went.
    told_until   date
);
GRANT SELECT, INSERT, UPDATE ON deletion_state TO panoptes_app;

-- Whoever turns it on, or has devices go sooner, hasn't seen what that means. So people are told again, and have a week again.
-- +goose StatementBegin
CREATE FUNCTION deletion_sooner() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'INSERT' OR NEW.by_age <> OLD.by_age OR NEW.kept_days < OLD.kept_days OR NEW.randomized_days < OLD.randomized_days THEN
        UPDATE public.deletion_state s SET announced_at = NULL WHERE s.org_id = NEW.org_id;
    END IF;
    RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER deletion_sooner AFTER INSERT OR UPDATE ON deletion_settings FOR EACH ROW EXECUTE FUNCTION deletion_sooner();

-- +goose Down
DROP TRIGGER deletion_sooner ON deletion_settings;
DROP FUNCTION deletion_sooner;
DROP TABLE deletion_state;
