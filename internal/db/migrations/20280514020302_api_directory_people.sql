-- +goose Up

-- What a directory says about people who have signed in to the network: their full name and their department. Nobody else is asked about.
-- It's read with the computers, and goes with the last sign-in.
CREATE TABLE directory_people (
    org_id       text        NOT NULL,
    -- signin_seen.identity_key: the permanent ID of the account.
    identity_key text        NOT NULL,
    -- Who has said it.
    source_id    text        NOT NULL,
    full_name    text        NOT NULL DEFAULT '' CHECK (char_length(full_name) <= 256),
    department   text        NOT NULL DEFAULT '' CHECK (char_length(department) <= 256),
    -- found_at is NULL if the directory never had them. Then this only says that they needn't be asked about before the next day.
    asked_at     timestamptz NOT NULL,
    found_at     timestamptz,
    -- They're gone after two complete answers without them, at least 20 hours apart. Their name stays.
    missed_reads integer     NOT NULL DEFAULT 0 CHECK (missed_reads >= 0),
    last_miss_at timestamptz,
    gone_at      timestamptz,
    PRIMARY KEY (org_id, identity_key),
    FOREIGN KEY (org_id, source_id) REFERENCES directory_computer_sources ON DELETE CASCADE
);
CREATE INDEX directory_people_source ON directory_people (org_id, source_id);

ALTER TABLE directory_computer_sources
    -- The permanent ID of the domain that its computers are in. That of a person there begins with it.
    ADD COLUMN domain_sid     text NOT NULL DEFAULT '',
    -- When it may be asked again only because of people who have signed in for the first time.
    ADD COLUMN people_next_at timestamptz;
UPDATE directory_computer_sources s SET domain_sid = coalesce((
    SELECT mode() WITHIN GROUP (ORDER BY regexp_replace(c.object_sid, '-[0-9]+$', '')) FROM directory_computers c
    WHERE c.org_id = s.org_id AND c.source_id = s.source_id AND c.object_sid <> '' AND c.gone_at IS NULL), '');

-- Whose devices have to be indexed again, because their name or department is another one. That happens in portions, and after_device is how
-- far it has come. Nobody ever waits for a row here: each change is one of its own.
CREATE TABLE directory_people_changed (
    org_id       text NOT NULL REFERENCES organizations,
    change_id    text NOT NULL DEFAULT gen_random_uuid()::text,
    identity_key text NOT NULL,
    after_device text NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, change_id)
);
CREATE INDEX device_whose_person ON device_whose (org_id, person) WHERE person <> '';
GRANT SELECT, INSERT, UPDATE, DELETE ON directory_people, directory_people_changed TO panoptes_app;

-- +goose StatementBegin
CREATE FUNCTION directory_people_changed() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.full_name <> '' OR OLD.department <> '' THEN
            INSERT INTO public.directory_people_changed (org_id, identity_key) VALUES (OLD.org_id, OLD.identity_key);
        END IF;
    ELSIF TG_OP = 'INSERT' AND (NEW.full_name <> '' OR NEW.department <> '')
        OR TG_OP = 'UPDATE' AND (OLD.full_name <> NEW.full_name OR OLD.department <> NEW.department) THEN
        INSERT INTO public.directory_people_changed (org_id, identity_key) VALUES (NEW.org_id, NEW.identity_key);
    END IF;
    RETURN NULL;
END
$$;
-- +goose StatementEnd

-- Whoever takes away somebody's last sign-in takes away their name, too: with a device, or with the server that reported it.
-- +goose StatementBegin
CREATE FUNCTION people_go_with_their_sign_ins() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    DELETE FROM public.directory_people p USING (SELECT DISTINCT g.org_id, g.identity_key FROM gone g WHERE g.kind = 'person') g
    WHERE p.org_id = g.org_id AND p.identity_key = g.identity_key
        AND NOT EXISTS (SELECT 1 FROM public.signin_seen s WHERE s.org_id = p.org_id AND s.kind = 'person' AND s.identity_key = p.identity_key);
    RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER directory_people_changed AFTER INSERT OR UPDATE OR DELETE ON directory_people FOR EACH ROW EXECUTE FUNCTION directory_people_changed();
CREATE TRIGGER people_go_with_their_sign_ins AFTER DELETE ON signin_seen REFERENCING OLD TABLE AS gone FOR EACH STATEMENT EXECUTE FUNCTION people_go_with_their_sign_ins();

-- +goose Down
DROP TRIGGER people_go_with_their_sign_ins ON signin_seen;
DROP TABLE directory_people_changed;
DROP TABLE directory_people;
DROP FUNCTION people_go_with_their_sign_ins;
DROP FUNCTION directory_people_changed;
DROP INDEX device_whose_person;
ALTER TABLE directory_computer_sources DROP COLUMN people_next_at, DROP COLUMN domain_sid;
