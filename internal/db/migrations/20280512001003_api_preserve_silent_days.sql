-- +goose Up
SET LOCAL lock_timeout = '3s';

-- Retiring a displaced switch is not a return. Keep the days that led to
-- retirement and forget checks made under the previous assignment.
-- Starts from: function:infrastructure_in_service af49419138f3
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION infrastructure_in_service() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.out_of_service_at IS NOT NULL AND OLD.out_of_service_at IS NULL THEN
        NEW.last_poller_eye_id := coalesce(OLD.poller_eye_id, NEW.last_poller_eye_id);
        NEW.poller_eye_id := NULL;
    ELSIF NEW.poller_eye_id IS NOT NULL THEN
        NEW.out_of_service_at := NULL;
        NEW.last_poller_eye_id := NULL;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        -- Never pair one eye's timeout with another eye's sweep, or a timeout at an old address with a new sweep.
        IF (NEW.poller_eye_id, NEW.address, NEW.address_space_id, NEW.displaced_at, NEW.out_of_service_at)
            IS DISTINCT FROM (OLD.poller_eye_id, OLD.address, OLD.address_space_id, OLD.displaced_at, OLD.out_of_service_at) THEN
            UPDATE public.infrastructure_state SET read_here_at = NULL
            WHERE org_id = NEW.org_id AND infrastructure_device_id = NEW.infrastructure_device_id;
            UPDATE public.infrastructure_contact SET unanswered_at = NULL, looked_at = NULL, alone_at = NULL,
                timeout_version = NULL, swept_at = NULL, sweep_since = NULL,
                timeouts = '{}', reached = '{}'
            WHERE org_id = NEW.org_id AND infrastructure_device_id = NEW.infrastructure_device_id;
        END IF;
        IF NEW.site_id IS DISTINCT FROM OLD.site_id THEN
            UPDATE public.infrastructure_state SET read_here_at = NULL
            WHERE org_id = NEW.org_id AND infrastructure_device_id = NEW.infrastructure_device_id;
        END IF;
        -- A new eye keeps the previous days. A return or a move starts them over.
        IF OLD.out_of_service_at IS NOT NULL AND NEW.out_of_service_at IS NULL
            OR OLD.displaced_at IS NOT NULL AND NEW.displaced_at IS NULL AND NEW.out_of_service_at IS NULL
            OR (NEW.address, NEW.address_space_id) IS DISTINCT FROM (OLD.address, OLD.address_space_id) THEN
            DELETE FROM public.infrastructure_sweep_replies WHERE org_id = NEW.org_id AND infrastructure_device_id = NEW.infrastructure_device_id;
            DELETE FROM public.infrastructure_silent_days WHERE org_id = NEW.org_id AND infrastructure_device_id = NEW.infrastructure_device_id;
        END IF;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION infrastructure_in_service() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.out_of_service_at IS NOT NULL AND OLD.out_of_service_at IS NULL THEN
        NEW.last_poller_eye_id := coalesce(OLD.poller_eye_id, NEW.last_poller_eye_id);
        NEW.poller_eye_id := NULL;
    ELSIF NEW.poller_eye_id IS NOT NULL THEN
        NEW.out_of_service_at := NULL;
        NEW.last_poller_eye_id := NULL;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        -- Never pair one eye's timeout with another eye's sweep, or a timeout at an old address with a new sweep.
        IF (NEW.poller_eye_id, NEW.address, NEW.address_space_id, NEW.displaced_at, NEW.out_of_service_at)
            IS DISTINCT FROM (OLD.poller_eye_id, OLD.address, OLD.address_space_id, OLD.displaced_at, OLD.out_of_service_at) THEN
            UPDATE public.infrastructure_state SET read_here_at = NULL
            WHERE org_id = NEW.org_id AND infrastructure_device_id = NEW.infrastructure_device_id;
            UPDATE public.infrastructure_contact SET unanswered_at = NULL, looked_at = NULL, alone_at = NULL, timeouts = '{}', reached = '{}'
            WHERE org_id = NEW.org_id AND infrastructure_device_id = NEW.infrastructure_device_id;
        END IF;
        -- A new eye keeps the previous days. A return or a move starts them over.
        IF OLD.out_of_service_at IS NOT NULL AND NEW.out_of_service_at IS NULL
            OR OLD.displaced_at IS NOT NULL AND NEW.displaced_at IS NULL
            OR (NEW.address, NEW.address_space_id) IS DISTINCT FROM (OLD.address, OLD.address_space_id) THEN
            DELETE FROM public.infrastructure_silent_days WHERE org_id = NEW.org_id AND infrastructure_device_id = NEW.infrastructure_device_id;
        END IF;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
