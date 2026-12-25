-- +goose Up

SET LOCAL lock_timeout = '3s';

-- Since when gear in a management network is read by itself. NULL: nobody has pressed there yet, or somebody has changed
-- the network since so that a login can go somewhere new.
ALTER TABLE management_networks ADD COLUMN reads_since timestamptz,
    -- When somebody last changed it so that a login can go somewhere new. Whoever has pressed for something before that
    -- hasn't seen that, so it doesn't count any more. What's to be left alone still is.
    ADD COLUMN widened_at timestamptz;
GRANT UPDATE (reads_since, widened_at) ON management_networks TO panoptes_app;

ALTER TABLE infrastructure_devices
    -- It's read because it's in a management network, with a login of that network, and not because an administrator has
    -- set just this device, address and eye with the password. Then it takes everything that internal/enroll/mayuse asks.
    ADD COLUMN by_network boolean NOT NULL DEFAULT false,
    -- Since when something else is at its address, by the hardware that answers there. Nobody reads it until it turns up
    -- somewhere else in a management network. Its history waits for it.
    ADD COLUMN displaced_at timestamptz,
    -- Since when other hardware has signed there. NULL while displaced_at is set: only that it isn't clear what's there, so
    -- it's looked at anew, and nothing that turns up elsewhere takes over its history because of that.
    ADD COLUMN other_at timestamptz,
    -- The newest config that its eye had when it got this device, or another address for it. What was read under that one or
    -- an older one was read somewhere else, so it says nothing about this device, whenever it was read. 0: that's not known,
    -- or nobody reads it. The trigger below writes it.
    ADD COLUMN moved_after bigint NOT NULL DEFAULT 0,
    -- When somebody has pressed to have one that was set by hand looked after by its network. It's read as before until the
    -- network's login has worked on it.
    ADD COLUMN hand_over_at timestamptz,
    -- A stack that has split, of which less than half answers at its address. That part is read on as this device, and it
    -- isn't decided yet which part the history goes on with.
    ADD COLUMN split_into text;
GRANT UPDATE (by_network, displaced_at, other_at, hand_over_at, moved_after, split_into) ON infrastructure_devices TO panoptes_app;

-- Versions count up for each eye. So whoever changes the eye or the address of a device has to set moved_after anew, and
-- here nobody can forget it, the version before included. It comes after infrastructure_in_service, which can change the eye.
-- +goose StatementBegin
CREATE FUNCTION infrastructure_moved() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.address, NEW.address_space_id, NEW.poller_eye_id) IS DISTINCT FROM (OLD.address, OLD.address_space_id, OLD.poller_eye_id) THEN
        NEW.moved_after := coalesce((SELECT max(c.version) FROM public.eye_configs c WHERE c.org_id = NEW.org_id AND c.eye_id = NEW.poller_eye_id), 0);
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER infrastructure_moved BEFORE UPDATE ON infrastructure_devices FOR EACH ROW EXECUTE FUNCTION infrastructure_moved();

-- What the part of a split stack is made of that answers at its address. See infrastructure_devices.split_into.
ALTER TABLE infrastructure_hardware
    -- When the reading was that has last said which device it is, or which engine it has now. Older ones change nothing.
    ADD COLUMN identity_at  timestamptz,
    ADD COLUMN part_since   timestamptz,
    ADD COLUMN part_serials text[]    NOT NULL DEFAULT '{}',
    ADD COLUMN part_ports   macaddr[] NOT NULL DEFAULT '{}';

-- Something else can be read at its address meanwhile.
DROP INDEX infrastructure_devices_one_per_address;
CREATE UNIQUE INDEX infrastructure_devices_one_per_address ON infrastructure_devices (org_id, address_space_id, address)
    WHERE out_of_service_at IS NULL AND displaced_at IS NULL;

-- What somebody has said about gear in the list of a management network: read it, or leave it alone. 'wait' is for what
-- was there at the press and wasn't in the list that somebody looked at, or was another one there.
CREATE TABLE gear_choices (
    org_id                text        NOT NULL,
    management_network_id text        NOT NULL,
    -- Its MAC address if that was known, otherwise its address. That's what the choice is about.
    about                 text        NOT NULL,
    ip                    inet        NOT NULL CHECK (family(ip) = 4 AND masklen(ip) = 32),
    mac                   macaddr,
    engine_id             bytea,
    wanted                text        NOT NULL CHECK (wanted IN ('read', 'leave', 'wait')),
    -- It looked like a device that's known, and somebody has said that it's one of its own.
    as_new                boolean     NOT NULL DEFAULT false,
    -- Excluded addresses of it that somebody knew about who has it read at another one all the same.
    despite               inet[]      NOT NULL DEFAULT '{}',
    chosen_at             timestamptz NOT NULL,
    chosen_by             text        NOT NULL,
    PRIMARY KEY (org_id, management_network_id, about),
    FOREIGN KEY (org_id, management_network_id) REFERENCES management_networks ON DELETE CASCADE,
    CHECK (about = coalesce(mac::text, host(ip)))
);

-- Each login that was tried on something that isn't read yet, one eye, one address and one engine at a time. The eye's
-- config calls it by try_id. What it answers is kept here, and joins no history before it's known which device it is.
CREATE TABLE gear_tries (
    org_id                text        NOT NULL,
    try_id                text        NOT NULL CHECK (try_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    management_network_id text        NOT NULL,
    address_space_id      text        NOT NULL,
    ip                    inet        NOT NULL CHECK (family(ip) = 4 AND masklen(ip) = 32),
    mac                   macaddr, -- who had the address then, if anybody knew
    eye_id                text        NOT NULL,
    login_id              text        NOT NULL,
    -- Which credentials it was. Somebody who enters others for the login wants them tried.
    login_entered_at      timestamptz NOT NULL,
    -- The only engine that gets anything signed.
    engine_id             bytea       NOT NULL,
    -- Somebody has pressed for just this one. Otherwise something strong says that it's gear.
    pressed               boolean     NOT NULL,
    -- Somebody has said that it's a device of its own, whatever its hardware looks like.
    as_new                boolean     NOT NULL DEFAULT false,
    -- trying: it's in the eye's config. refused: it has turned down the login. silent: it hasn't answered. other: another
    -- engine has. unclear: it has answered, and may be a device that's known. done: it's read. joined: a person has said that it's one with a device that's read at another
    -- address. dropped: the login may not
    -- go there any more.
    state                 text        NOT NULL CHECK (state IN ('trying', 'refused', 'silent', 'other', 'unclear', 'done', 'joined', 'dropped')),
    made_at               timestamptz NOT NULL,
    ended_at              timestamptz,
    -- What it said, all of it signed by that engine, and when it first and last did.
    first_answered_at     timestamptz,
    answered_at           timestamptz,
    system_name           text        NOT NULL DEFAULT '',
    boots                 bigint,
    started_at            timestamptz,
    units_at              timestamptz,
    interfaces_at         timestamptz,
    addresses_at          timestamptz,
    serial_numbers        text[]      NOT NULL DEFAULT '{}',
    port_macs             macaddr[]   NOT NULL DEFAULT '{}',
    own_addresses         inet[]      NOT NULL DEFAULT '{}',
    -- The device that's read elsewhere and has the MAC address that was seen here, if that's why it was tried.
    trace_of              text,
    -- The device that was set by hand and is to be handed over to the network, if this is about that.
    hand_over             text,
    -- Which press that was. If somebody has changed since how the device is read, that's what counts.
    hand_over_at          timestamptz,
    -- The polled device that it may be, or that it has become.
    looks_like            text,
    why                   text        NOT NULL DEFAULT '',
    -- For unclear: what was known about looks_like, and who had the address, when that was last looked at. Once that's
    -- something else, it can have become clear.
    judged_as             text,
    -- It has ended, and its eye's config is without it.
    put_away              boolean     NOT NULL DEFAULT false,
    PRIMARY KEY (org_id, try_id),
    FOREIGN KEY (org_id, management_network_id) REFERENCES management_networks ON DELETE CASCADE,
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes ON DELETE CASCADE,
    FOREIGN KEY (org_id, login_id) REFERENCES snmp_logins ON DELETE CASCADE,
    CHECK ((state = 'trying') = (ended_at IS NULL))
);
CREATE UNIQUE INDEX gear_tries_one_at_a_time ON gear_tries (org_id, address_space_id, ip) WHERE state = 'trying';
CREATE INDEX gear_tries_at ON gear_tries (org_id, management_network_id, ip, made_at);
CREATE INDEX gear_tries_for ON gear_tries (org_id, eye_id) WHERE state = 'trying';

-- Logins that aren't tried on new gear of a network for now, because too much there has turned them down.
CREATE TABLE gear_pauses (
    org_id                text        NOT NULL,
    management_network_id text        NOT NULL,
    login_id              text        NOT NULL,
    since                 timestamptz NOT NULL,
    until                 timestamptz NOT NULL,
    -- How often in a row. It says how long the pause is. 0: somebody has had it tried again at that moment, and nobody who
    -- turned it down before counts.
    times                 integer     NOT NULL CHECK (times >= 0),
    refused_by            integer     NOT NULL,
    PRIMARY KEY (org_id, management_network_id, login_id),
    FOREIGN KEY (org_id, management_network_id) REFERENCES management_networks ON DELETE CASCADE,
    FOREIGN KEY (org_id, login_id) REFERENCES snmp_logins ON DELETE CASCADE
);

-- What people have been told about, so that they're told once. about is an address, a login or a device.
CREATE TABLE gear_told (
    org_id                text        NOT NULL,
    management_network_id text        NOT NULL,
    cause                 text        NOT NULL,
    about                 text        NOT NULL,
    told_at               timestamptz NOT NULL,
    PRIMARY KEY (org_id, management_network_id, cause, about),
    FOREIGN KEY (org_id, management_network_id) REFERENCES management_networks ON DELETE CASCADE
);
GRANT SELECT, INSERT, UPDATE, DELETE ON gear_choices, gear_tries, gear_pauses, gear_told TO panoptes_app;

-- Questions about gear are alerts of a kind of their own. Whoever hears of an eye that's offline hears of these too, over
-- the same channels and for the same sites, until they choose otherwise.
INSERT INTO notification_subscriptions (org_id, trigger, channel_id, all_sites, randomized, roaming)
    SELECT org_id, 'network_gear', channel_id, all_sites, randomized, roaming FROM notification_subscriptions WHERE trigger = 'eye_offline' ON CONFLICT DO NOTHING;
INSERT INTO notification_subscription_sites (org_id, trigger, channel_id, site_id)
    SELECT org_id, 'network_gear', channel_id, site_id FROM notification_subscription_sites WHERE trigger = 'eye_offline' ON CONFLICT DO NOTHING;

-- +goose Down
DROP TRIGGER infrastructure_moved ON infrastructure_devices;
DROP FUNCTION infrastructure_moved();
-- The version before takes all of these for devices that an administrator has set by hand. What was read because of a
-- network loses its login, and its eye gets a config without it. Its history stays, and somebody can set it by hand.
UPDATE eyes e SET config_incomplete_since = coalesce(e.config_incomplete_since, now())
    WHERE EXISTS (SELECT 1 FROM infrastructure_devices d WHERE d.org_id = e.org_id AND d.poller_eye_id = e.eye_id AND d.by_network)
        OR EXISTS (SELECT 1 FROM gear_tries t WHERE t.org_id = e.org_id AND t.eye_id = e.eye_id AND (t.state = 'trying' OR NOT t.put_away));
DELETE FROM infrastructure_snmp s USING infrastructure_devices d WHERE d.org_id = s.org_id AND d.infrastructure_device_id = s.infrastructure_device_id AND d.by_network;
UPDATE infrastructure_devices SET poller_eye_id = NULL WHERE by_network AND poller_eye_id IS NOT NULL;
-- Another one can be at its address, and only one can be in service there.
UPDATE infrastructure_devices SET out_of_service_at = now() WHERE displaced_at IS NOT NULL AND out_of_service_at IS NULL;
DELETE FROM notification_subscriptions WHERE trigger = 'network_gear';
DROP TABLE gear_told;
DROP TABLE gear_pauses;
DROP TABLE gear_tries;
DROP TABLE gear_choices;
DROP INDEX infrastructure_devices_one_per_address;
CREATE UNIQUE INDEX infrastructure_devices_one_per_address ON infrastructure_devices (org_id, address_space_id, address) WHERE out_of_service_at IS NULL;
ALTER TABLE infrastructure_hardware DROP COLUMN identity_at, DROP COLUMN part_since, DROP COLUMN part_serials, DROP COLUMN part_ports;
ALTER TABLE infrastructure_devices DROP COLUMN by_network, DROP COLUMN displaced_at, DROP COLUMN other_at, DROP COLUMN hand_over_at, DROP COLUMN moved_after, DROP COLUMN split_into;
ALTER TABLE management_networks DROP COLUMN reads_since, DROP COLUMN widened_at;
