-- +goose Up

-- Single addresses of the management networks that an eye is to ask for their SNMPv3 engine at once, and not only once a
-- day. There's a row for as long as there's a reason for that, also once it was asked as often as it gets.
CREATE TABLE engine_looks (
    org_id                text        NOT NULL,
    management_network_id text        NOT NULL,
    eye_id                text        NOT NULL,
    ip                    inet        NOT NULL CHECK (family(ip) = 4 AND masklen(ip) = 32),
    -- Why, and since when. Something later starts over. new: somebody else has the address. back: whoever has it was
    -- missing. freed: it was excluded. gear: it's a switch, a router or an access point that isn't read any more.
    since                 timestamptz NOT NULL,
    kind                  text        NOT NULL CHECK (kind IN ('new', 'back', 'freed', 'gear')),
    -- The look in the eye's config that it's in, and since when. NULL: the eye has reported that one, or there was none.
    look_id               text,
    put_at                timestamptz,
    -- How often it was asked, and how often in a row the eye couldn't ask it.
    times                 integer     NOT NULL DEFAULT 0,
    missed                integer     NOT NULL DEFAULT 0,
    -- When it's due. NULL: never again.
    next_at               timestamptz,
    PRIMARY KEY (org_id, management_network_id, eye_id, ip),
    -- Not to management_network_eyes: those are taken out and put back whenever somebody saves the network.
    FOREIGN KEY (org_id, management_network_id) REFERENCES management_networks ON DELETE CASCADE,
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes ON DELETE CASCADE,
    CHECK ((look_id IS NULL) = (put_at IS NULL))
);
CREATE INDEX engine_looks_out ON engine_looks (org_id, eye_id) WHERE look_id IS NOT NULL;

-- When each eye last got a look in its config.
CREATE TABLE engine_lists (
    org_id text        NOT NULL,
    eye_id text        NOT NULL,
    put_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, eye_id),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes ON DELETE CASCADE
);

-- Each time that an eye has asked an address at once, for a day. It's about the address, whoever has it.
CREATE TABLE engine_asked (
    org_id                text        NOT NULL,
    management_network_id text        NOT NULL,
    eye_id                text        NOT NULL,
    ip                    inet        NOT NULL CHECK (family(ip) = 4 AND masklen(ip) = 32),
    look_id               text        NOT NULL,
    asked_at              timestamptz NOT NULL,
    PRIMARY KEY (org_id, eye_id, management_network_id, ip, look_id),
    FOREIGN KEY (org_id, management_network_id) REFERENCES management_networks ON DELETE CASCADE,
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes ON DELETE CASCADE
);

-- Which addresses the eye's newest config has it leave alone there, because another address of the same device is excluded.
ALTER TABLE management_network_eyes ADD COLUMN left_alone inet[] NOT NULL DEFAULT '{}';
GRANT UPDATE (left_alone) ON management_network_eyes TO panoptes_app;

-- Whoever had the eyes ask there was told that it's once a day. The page says once that this has changed.
ALTER TABLE management_networks ADD COLUMN asked_once_a_day boolean NOT NULL DEFAULT false;
UPDATE management_networks SET asked_once_a_day = true WHERE asks;

-- Whether a run that asks who's there (engine_discovery) has asked everybody that it could. NULL: it's another method, or
-- the eye is from before that.
ALTER TABLE collection_runs ADD COLUMN asked_all boolean;

-- Exclusions that were deleted or made smaller, for each eye. Whoever was excluded while an eye went through a network
-- hasn't been asked by it, and nobody would know. The version is that of the eye's newest config from before: only a run
-- under a later one has asked them.
CREATE TABLE exclusions_ended (
    org_id           text        NOT NULL,
    exclusion_id     text        NOT NULL,
    eye_id           text        NOT NULL,
    address_space_id text,       -- NULL: in every address space
    cidr             cidr        NOT NULL,
    ended_at         timestamptz NOT NULL,
    config_version   bigint      NOT NULL,
    PRIMARY KEY (org_id, eye_id, exclusion_id, ended_at),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes ON DELETE CASCADE
);

-- +goose StatementBegin
CREATE FUNCTION note_exclusion_ended() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.cidr >>= OLD.cidr AND (NEW.address_space_id IS NULL OR NEW.address_space_id IS NOT DISTINCT FROM OLD.address_space_id) THEN
        RETURN NULL; -- it still has all of them
    END IF;
    INSERT INTO public.exclusions_ended (org_id, exclusion_id, eye_id, address_space_id, cidr, ended_at, config_version)
        SELECT OLD.org_id, OLD.exclusion_id, e.eye_id, OLD.address_space_id, OLD.cidr, pg_catalog.now(),
            coalesce((SELECT max(c.version) FROM public.eye_configs c WHERE c.org_id = e.org_id AND c.eye_id = e.eye_id), 0)
        FROM public.eyes e WHERE e.org_id = OLD.org_id
        ON CONFLICT DO NOTHING;
    RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE TRIGGER exclusion_ended AFTER DELETE OR UPDATE OF cidr, address_space_id ON exclusions FOR EACH ROW EXECUTE FUNCTION note_exclusion_ended();

-- Devices with a known MAC address, by their open binding, that the last complete sweep of a management network has missed.
-- Once one is back, it's asked like somebody new. The binding has only its newest sighting, so that has to be noted while
-- it's away.
CREATE TABLE missed_bindings (
    org_id     text        NOT NULL,
    binding_id text        NOT NULL,
    missed_at  timestamptz NOT NULL, -- when the newest sweep began that missed it
    back_at    timestamptz,          -- NULL: it isn't yet
    PRIMARY KEY (org_id, binding_id)
);

-- What came of that at the addresses of gear, by day in UTC: an eye that may look there has looked, and somebody has
-- answered or nobody. That's about one address, and never about its network.
-- Nobody only counts if there was no contest for the address then, and if the eye had an answer there before.
CREATE TABLE address_looks (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL CHECK (family(ip) = 4 AND masklen(ip) = 32),
    eye_id           text        NOT NULL,
    day              date        NOT NULL,
    looked_at        timestamptz NOT NULL,
    answered         boolean     NOT NULL,
    PRIMARY KEY (org_id, address_space_id, ip, eye_id, day),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces,
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes ON DELETE CASCADE
);
GRANT SELECT, INSERT, UPDATE, DELETE ON engine_looks, address_looks, exclusions_ended, missed_bindings, engine_asked, engine_lists TO panoptes_app;

-- +goose Down
DROP TRIGGER exclusion_ended ON exclusions;
DROP FUNCTION note_exclusion_ended();
DROP TABLE exclusions_ended;
DROP TABLE missed_bindings;
DROP TABLE engine_asked;
DROP TABLE engine_lists;
ALTER TABLE collection_runs DROP COLUMN asked_all;
ALTER TABLE management_network_eyes DROP COLUMN left_alone;
ALTER TABLE management_networks DROP COLUMN asked_once_a_day;
DROP TABLE address_looks;
DROP TABLE engine_looks;
