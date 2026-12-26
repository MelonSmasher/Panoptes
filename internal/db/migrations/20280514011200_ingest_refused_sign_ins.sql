-- +goose Up
-- Who wasn't let into the network, where and why, by day. See package refusals.
--
-- It goes by MAC address, whether or not a device has it: one that's always refused never gets an IP address, so nobody else has seen it.
-- None of this says whose a device is.
CREATE TABLE signin_refusals (
    org_id       text        NOT NULL,
    server_id    text        NOT NULL,
    -- For whoever goes through them page by page.
    refusal_id   bigint      GENERATED ALWAYS AS IDENTITY,
    day          date        NOT NULL,
    mac          macaddr     NOT NULL,
    kind         text        NOT NULL CHECK (kind IN ('person', 'unknown', 'computer')),
    -- The account's permanent ID, as in signin_days, and what it's called. For a computer it's only the name that it gave.
    -- What somebody typed that isn't an account can be a password, so nobody keeps it, not here and not elsewhere.
    identity_key text        NOT NULL CHECK ((identity_key <> '') = (kind = 'person')),
    account      text        NOT NULL CHECK (CASE kind WHEN 'person' THEN account <> '' WHEN 'unknown' THEN account = '' ELSE true END),
    reason       text        NOT NULL CHECK (reason IN ('wrong password', 'password expired', 'account locked', 'account disabled', 'no such account',
                                 'not allowed', 'certificate not accepted', 'method not accepted', 'server couldn''t check', 'other')),
    -- The server's own number for a reason that isn't one of the others. 0: it didn't say.
    code         integer     NOT NULL CHECK (code = 0 OR reason = 'other'),
    -- What asked for the device: an access point or a switch. All of the place is empty for the places that were too many.
    nas          text        NOT NULL,
    nas_address  text        NOT NULL,
    -- Wi-Fi or Ethernet, the name of the Wi-Fi, and the number that a switch gave for the port. 0: there's none.
    port         text        NOT NULL,
    wifi         text        NOT NULL,
    nas_port     bigint      NOT NULL,
    first_at     timestamptz NOT NULL,
    last_at      timestamptz NOT NULL,
    total        bigint      NOT NULL,
    PRIMARY KEY (org_id, server_id, day, mac, kind, identity_key, reason, code, nas, nas_address, port, wifi, nas_port),
    FOREIGN KEY (org_id, server_id) REFERENCES signin_servers ON DELETE CASCADE
);
CREATE INDEX signin_refusals_newest ON signin_refusals (org_id, last_at DESC, refusal_id DESC);
CREATE INDEX signin_refusals_device ON signin_refusals (org_id, mac, last_at DESC);
CREATE INDEX signin_refusals_person ON signin_refusals (org_id, identity_key, last_at DESC) WHERE kind = 'person';
-- For whoever looks for a person by name.
CREATE INDEX signin_refusals_called ON signin_refusals (org_id, lower(account)) WHERE kind = 'person';
CREATE INDEX signin_refusals_age ON signin_refusals (day);

-- How much came from a server on a day, by when it came. Past a limit, refusals are only counted, or somebody who makes up names and
-- addresses could fill the disk.
CREATE TABLE signin_refused_days (
    org_id    text    NOT NULL,
    server_id text    NOT NULL,
    day       date    NOT NULL,
    kind      text    NOT NULL,
    -- How many rows that made, and how many refusals were only counted.
    rows      integer NOT NULL,
    counted   bigint  NOT NULL,
    PRIMARY KEY (org_id, server_id, day, kind),
    FOREIGN KEY (org_id, server_id) REFERENCES signin_servers ON DELETE CASCADE
);

-- On which devices people were let in, for 90 days: also on those of which signin_days has nothing, because they're visitors', nobody knows them,
-- or two have the same address. Whoever is refused there is somebody who's known, and that's no guess.
CREATE TABLE signin_let_in (
    org_id       text        NOT NULL,
    server_id    text        NOT NULL,
    mac          macaddr     NOT NULL,
    identity_key text        NOT NULL,
    account      text        NOT NULL CHECK (account <> ''),
    last_at      timestamptz NOT NULL,
    PRIMARY KEY (org_id, server_id, mac, identity_key),
    FOREIGN KEY (org_id, server_id) REFERENCES signin_servers ON DELETE CASCADE
);
CREATE INDEX signin_let_in_person ON signin_let_in (org_id, identity_key, mac);
CREATE INDEX signin_let_in_age ON signin_let_in (last_at);

-- What was tried in ten minutes, for telling when somebody is guessing: the names on a device, or the devices of a person's name. Each name is a
-- number of 65,536 that depends on a secret, which only the running program has. So this says how many there were, and with nothing else that's stored
-- can anybody find out what they were. It goes after two hours, and a backup leaves it out.
CREATE TABLE signin_tries (
    org_id  text        NOT NULL REFERENCES organizations,
    kind    text        NOT NULL CHECK (kind IN ('device', 'person')),
    -- As in signin_guesses.
    about   text        NOT NULL,
    since   timestamptz NOT NULL,
    numbers integer[]   NOT NULL,
    PRIMARY KEY (org_id, kind, about, since)
);
CREATE INDEX signin_tries_age ON signin_tries (since);

-- That people were told of somebody guessing, so that they aren't told all day: on a device, or with a person's name.
CREATE TABLE signin_guesses (
    org_id  text        NOT NULL REFERENCES organizations,
    kind    text        NOT NULL CHECK (kind IN ('device', 'person')),
    -- The device's MAC address, or the account's permanent ID.
    about   text        NOT NULL,
    told_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, kind, about)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON signin_refusals, signin_refused_days, signin_let_in, signin_tries, signin_guesses TO panoptes_app;

-- If another device has the same MAC address, nobody can tell which of the two it was, as with signin_days.
INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
    ('signin_refusals', 'goes', 0, 't.mac IN (SELECT mac FROM macs)', ''),
    ('signin_let_in', 'goes', 0, 't.mac IN (SELECT mac FROM macs)', ''),
    ('signin_tries', 'goes', 0, 't.kind = ''device'' AND t.about IN (SELECT mac::text FROM macs)', ''),
    ('signin_guesses', 'goes', 0, 't.kind = ''device'' AND t.about IN (SELECT mac::text FROM macs)', ''),
    -- An event about a device that nobody knew then only has its MAC address, and forgets that.
    ('events', 'changes', 0, $q$t.type = 'signin.guessing' AND t.device_id IS NULL AND EXISTS (SELECT 1 FROM alone m WHERE position(decode(replace(m.mac::text, ':', ''), 'hex') IN t.event) > 0)$q$,
        $q$event = blanked(t.event, ARRAY(SELECT decode(replace(m.mac::text, ':', ''), 'hex') FROM alone m))$q$),
    -- And so does what people were told of it, also where it's a part of a link.
    ('alerts', 'changes', 1, $q$(t.trigger = 'password_guessing' OR t.type = 'digest') AND EXISTS (SELECT 1 FROM alone m WHERE position(m.mac::text IN t.content::text) > 0)$q$,
        $q$content = regexp_replace(t.content::text, (SELECT string_agg(replace(m.mac::text, ':', '(?::|%3A)'), '|') FROM alone m), '00:00:00:00:00:00', 'g')::json$q$),
    ('alert_digest_items', 'changes', 0, $q$t.trigger = 'password_guessing' AND EXISTS (SELECT 1 FROM alone m WHERE position(m.mac::text IN t.content::text) > 0)$q$,
        $q$content = regexp_replace(t.content::text, (SELECT string_agg(replace(m.mac::text, ':', '(?::|%3A)'), '|') FROM alone m), '00:00:00:00:00:00', 'g')::json$q$);

-- Somebody guessing is an alert of its own. Whoever hears of an eye that's offline hears of it too, over the same channels, until they
-- choose otherwise. If nobody does, every channel gets it. It goes for all sites, because a device that was never let in is at none.
INSERT INTO notification_subscriptions (org_id, trigger, channel_id, all_sites)
    SELECT c.org_id, 'password_guessing', c.channel_id, true FROM notification_channels c
    WHERE c.deleted_at IS NULL AND (EXISTS (SELECT 1 FROM notification_subscriptions s WHERE s.org_id = c.org_id AND s.channel_id = c.channel_id AND s.trigger = 'eye_offline')
        OR NOT EXISTS (SELECT 1 FROM notification_subscriptions s WHERE s.org_id = c.org_id AND s.trigger = 'eye_offline'))
    ON CONFLICT DO NOTHING;

-- +goose Down
DELETE FROM notification_subscriptions WHERE trigger = 'password_guessing';
-- The version before shows an event that it doesn't know to everybody, and these are for administrators.
DELETE FROM events WHERE type = 'signin.guessing';
DELETE FROM device_stores WHERE table_name IN ('signin_refusals', 'signin_let_in', 'signin_tries', 'signin_guesses') OR table_name IN ('events', 'alerts', 'alert_digest_items') AND fate = 'changes';
DROP TABLE signin_guesses, signin_tries, signin_let_in, signin_refused_days, signin_refusals;
