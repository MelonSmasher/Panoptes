-- +goose Up

SET LOCAL lock_timeout = '3s';

-- When there was last a sign of each switch, router and access point, and what came of reading it. That it was tried, that
-- it was read and that it's there are three things: an eye can be alive and read nothing, and a switch can be there and
-- turn down its login. When it was last read is answered_at in infrastructure_state.
CREATE TABLE infrastructure_contact (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    -- The last sign that it's there: a reading, or one of its own MAC addresses. An answer at its address only counts in
    -- a network where nobody sees MAC addresses. It's looked for once a device hasn't been read for half an hour.
    confirmed_at             timestamptz,
    -- When its eye last sent it something in vain. An eye that may not send, or has no way there, doesn't try.
    tried_at                 timestamptz,
    -- The last try without any answer, and the last one that was turned down. Nobody has signed the latter.
    unanswered_at            timestamptz,
    refused_at               timestamptz,
    -- The last try that found another MAC address there than the one that the login is for. Nothing was sent then.
    other_at                 timestamptz,
    -- When its eye last looked at its network and saw others there who aren't gateways, and when it looked and saw nobody else.
    looked_at                timestamptz,
    alone_at                 timestamptz,
    -- When somebody last answered at its address, and at another one that it lists. Whoever answers has signed nothing. The
    -- former is a sign of it where nobody sees MAC addresses. The latter only says that nobody can tell whether it's silent.
    there_at                 timestamptz,
    maybe_at                 timestamptz,
    -- Attempts in these windows are inconclusive. Keep overlapping windows as one for the duration of an eye's backlog.
    doubtful                 tstzmultirange NOT NULL DEFAULT '{}',
    -- A later try can be doubtful while an earlier one still counts. Keep the times and the intervals with a
    -- successful local sweep for the same backlog, only for the current assignment.
    timeouts                 timestamptz[] NOT NULL DEFAULT '{}',
    reached                  tstzmultirange NOT NULL DEFAULT '{}',
    PRIMARY KEY (org_id, infrastructure_device_id),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
) WITH (fillfactor = 70);
GRANT SELECT, INSERT, UPDATE, DELETE ON infrastructure_contact TO panoptes_app;

-- These days are independent of infrastructure_unanswered_days. Only SNMPv2c uses that table, including on rollback.
CREATE TABLE infrastructure_silent_days (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    day                      date        NOT NULL,
    reason                   text        NOT NULL CHECK (reason IN ('sweep', 'neighbor', 'interface', 'discovery')),
    at                       timestamptz NOT NULL,
    PRIMARY KEY (org_id, infrastructure_device_id, day),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
);
GRANT SELECT, INSERT, UPDATE, DELETE ON infrastructure_silent_days TO panoptes_app;

-- A successful reading only vouches for reaching neighbors until the assignment changes.
ALTER TABLE infrastructure_state ADD COLUMN read_here_at timestamptz;

-- What the version before did, and one more thing.
-- Starts from: function:infrastructure_in_service 190e8bab459c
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
    RETURN NEW;
END $$;
-- +goose StatementEnd
ALTER TABLE infrastructure_state DROP COLUMN read_here_at;
DROP TABLE infrastructure_silent_days;
DROP TABLE infrastructure_contact;
