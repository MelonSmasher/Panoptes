-- +goose Up
-- Starts from: function:infrastructure_moved 7c225de1fdfc
-- After an older database was restored, an eye can have a newer config than any that's in there. Its next one is above what
-- it says that it has (see outbox.WriteEyeConfig), and what it reads by that one still goes to the address from before.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION infrastructure_moved() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.address, NEW.address_space_id, NEW.poller_eye_id) IS DISTINCT FROM (OLD.address, OLD.address_space_id, OLD.poller_eye_id) THEN
        NEW.moved_after := greatest(0,
            (SELECT max(c.version) FROM public.eye_configs c WHERE c.org_id = NEW.org_id AND c.eye_id = NEW.poller_eye_id),
            (SELECT h.applied_config_version FROM public.eye_heartbeats h WHERE h.org_id = NEW.org_id AND h.eye_id = NEW.poller_eye_id));
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION infrastructure_moved() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.address, NEW.address_space_id, NEW.poller_eye_id) IS DISTINCT FROM (OLD.address, OLD.address_space_id, OLD.poller_eye_id) THEN
        NEW.moved_after := coalesce((SELECT max(c.version) FROM public.eye_configs c WHERE c.org_id = NEW.org_id AND c.eye_id = NEW.poller_eye_id), 0);
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
