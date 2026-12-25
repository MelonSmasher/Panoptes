-- What people see and decide about trying every TCP port: whether somebody has answered the question, ranges that are left out,
-- what a round found, and what people have been told of.

-- +goose Up
SET LOCAL lock_timeout = '3s';

ALTER TABLE organizations
    -- Somebody has decided about it, either way. whole_blocks alone can't tell a no from nobody having been asked.
    ADD COLUMN every_port_answered boolean NOT NULL DEFAULT false,
    -- The devices that whole_blocks is about, while only some may have it. Empty: all of them.
    ADD COLUMN every_port_names text[] NOT NULL DEFAULT '{}',
    -- The devices that the role results goes by, as it said at its last start. NULL: it hasn't said yet.
    ADD COLUMN every_port_results text[],
    -- When somebody switched it on for the first time. Some ports can only have been found since then.
    ADD COLUMN every_port_since timestamptz;
GRANT UPDATE (every_port_answered, every_port_names, every_port_results, every_port_since) ON organizations TO panoptes_app;

ALTER TABLE ranges
    -- Somebody has left this range out of it.
    ADD COLUMN every_port_off boolean NOT NULL DEFAULT false;
GRANT UPDATE (every_port_off) ON ranges TO panoptes_app;

-- Whether people have heard of it.
ALTER TABLE block_stops ADD COLUMN told boolean NOT NULL DEFAULT false;
ALTER TABLE device_block_state ADD COLUMN told_off boolean NOT NULL DEFAULT false;
ALTER TABLE workers ADD COLUMN shut_out_told boolean NOT NULL DEFAULT false;
GRANT UPDATE (shut_out_told) ON workers TO panoptes_app;

-- A range that's left out is a stop like any other. So whoever goes by the stops, such as a worker that's in the middle of it,
-- goes by this too. It has no end, but a date is what everybody can read.
-- +goose StatementBegin
CREATE FUNCTION range_every_port_stop() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP <> 'INSERT' THEN
        DELETE FROM public.block_stops WHERE org_id = OLD.org_id AND stop_id = 'range ' || OLD.range_id;
    END IF;
    IF TG_OP <> 'DELETE' AND NEW.every_port_off THEN
        INSERT INTO public.block_stops (org_id, stop_id, address_space_id, cidr, reason, until_at, told)
        VALUES (NEW.org_id, 'range ' || NEW.range_id, NEW.address_space_id, NEW.cidr, 'switched_off', '9999-01-01 00:00:00+00', true);
    END IF;
    RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER range_every_port_added AFTER INSERT ON ranges FOR EACH ROW WHEN (NEW.every_port_off) EXECUTE FUNCTION range_every_port_stop();
CREATE TRIGGER range_every_port_changed AFTER UPDATE ON ranges FOR EACH ROW WHEN (OLD.every_port_off OR NEW.every_port_off) EXECUTE FUNCTION range_every_port_stop();
CREATE TRIGGER range_every_port_removed AFTER DELETE ON ranges FOR EACH ROW WHEN (OLD.every_port_off) EXECUTE FUNCTION range_every_port_stop();

-- The open ports that a round came across, and no usual scan would have tried.
CREATE TABLE round_finds (
    org_id           text        NOT NULL REFERENCES organizations ON DELETE CASCADE,
    job_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL,
    port             integer     NOT NULL CHECK (port BETWEEN 1 AND 65535),
    device_id        text        NOT NULL,
    -- When it was found, which is its first_seen among the services.
    found_at         timestamptz NOT NULL,
    -- When that part of the round had ended. Everything from one job has the same.
    ended_at         timestamptz NOT NULL,
    PRIMARY KEY (org_id, job_id, address_space_id, ip, port),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces ON DELETE CASCADE,
    FOREIGN KEY (org_id, device_id) REFERENCES devices ON DELETE CASCADE
);
CREATE INDEX round_finds_device ON round_finds (org_id, device_id, ended_at DESC);
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE round_finds TO panoptes_app;

-- Which parts of a round nobody has looked through for that yet.
ALTER TABLE enrichment_runs ADD COLUMN finds_noted boolean NOT NULL DEFAULT false;
CREATE INDEX enrichment_runs_finds ON enrichment_runs (org_id) WHERE is_block AND ended_at IS NOT NULL AND NOT finds_noted;

-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
            ('round_finds', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$) ON CONFLICT DO NOTHING;
    END IF;
END $do$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL lock_timeout = '3s';
-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        DELETE FROM device_stores WHERE table_name = 'round_finds';
    END IF;
END $do$;
-- +goose StatementEnd
DROP INDEX enrichment_runs_finds;
ALTER TABLE enrichment_runs DROP COLUMN finds_noted;
DROP TABLE round_finds;
DROP TRIGGER range_every_port_removed ON ranges;
DROP TRIGGER range_every_port_changed ON ranges;
DROP TRIGGER range_every_port_added ON ranges;
DROP FUNCTION range_every_port_stop;
DELETE FROM block_stops WHERE reason = 'switched_off';
ALTER TABLE workers DROP COLUMN shut_out_told;
ALTER TABLE device_block_state DROP COLUMN told_off;
ALTER TABLE block_stops DROP COLUMN told;
ALTER TABLE ranges DROP COLUMN every_port_off;
-- Without the names, a yes for a few would be one for all as soon as somebody goes forward again.
UPDATE organizations SET whole_blocks = false WHERE whole_blocks;
ALTER TABLE organizations DROP COLUMN every_port_since, DROP COLUMN every_port_results, DROP COLUMN every_port_names, DROP COLUMN every_port_answered;
