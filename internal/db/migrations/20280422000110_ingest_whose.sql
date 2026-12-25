-- +goose Up
-- Whose a device is, and who mainly uses it, from the sign-ins to the network and from what people say. All of it is worked out anew each
-- time from what's here: see package whose. The days that people signed in on are in signin_days, and go by count, not by age.

-- Every person and every computer that has signed in on a MAC address through a server, and the computers' names that were refused,
-- since the first time. This stays for as long as a device has the address.
CREATE TABLE signin_seen (
    org_id       text        NOT NULL,
    server_id    text        NOT NULL,
    mac          macaddr     NOT NULL,
    -- person, computer or hint, as in signin_days. All hints on an address are one row, with the last name.
    kind         text        NOT NULL,
    identity_key text        NOT NULL,
    account      text        NOT NULL,
    first_at     timestamptz NOT NULL,
    last_at      timestamptz NOT NULL,
    -- All of its days are still in signin_days.
    whole        boolean     NOT NULL,
    -- The policies that it came through, and the last day of each.
    policies     jsonb       NOT NULL,
    PRIMARY KEY (org_id, server_id, mac, kind, identity_key),
    FOREIGN KEY (org_id, server_id) REFERENCES signin_servers ON DELETE CASCADE
);
CREATE INDEX signin_seen_mac ON signin_seen (org_id, mac);
CREATE INDEX signin_seen_account ON signin_seen (org_id, kind, identity_key);

-- When the hourly run last went through signin_days, and when it last threw away the days that are too many.
CREATE TABLE whose_runs (
    org_id    text        PRIMARY KEY REFERENCES organizations,
    seen_at   timestamptz NOT NULL,
    pruned_at timestamptz NOT NULL,
    -- When the first run was through. Until then, nobody can say of a device that nothing is known.
    finished_at timestamptz
);

-- MAC addresses from which something was taken away, with a server that was deleted, or that two devices had until then. Nobody can tell any more who was the first there, and
-- only a later sign-in can make a device personal.
CREATE TABLE signin_taken (
    org_id   text        NOT NULL REFERENCES organizations,
    mac      macaddr     NOT NULL,
    taken_at timestamptz,
    -- The last sign-in that the import didn't store, such as a visitor's, or above a limit. That's one of many, so it takes nobody's name away.
    -- But it could have been one through another policy, or the very first.
    skipped_at timestamptz,
    CHECK (taken_at IS NOT NULL OR skipped_at IS NOT NULL),
    PRIMARY KEY (org_id, mac)
);

-- The network policies that an administrator has said something about. Two servers can use one name for different things.
CREATE TABLE signin_policies (
    org_id    text        NOT NULL,
    server_id text        NOT NULL,
    policy    text        NOT NULL,
    -- It's only for personal devices.
    personal  boolean     NOT NULL,
    set_by    text        NOT NULL,
    set_at    timestamptz NOT NULL,
    PRIMARY KEY (org_id, server_id, policy),
    FOREIGN KEY (org_id, server_id) REFERENCES signin_servers ON DELETE CASCADE,
    FOREIGN KEY (org_id, set_by) REFERENCES users (org_id, user_id)
);

-- Accounts that an administrator has left out: they count nowhere. And those that were offered for that and count.
CREATE TABLE signin_accounts (
    org_id       text        NOT NULL REFERENCES organizations,
    identity_key text        NOT NULL,
    account      text        NOT NULL,
    person       boolean     NOT NULL,
    set_by       text        NOT NULL,
    set_at       timestamptz NOT NULL,
    PRIMARY KEY (org_id, identity_key),
    FOREIGN KEY (org_id, set_by) REFERENCES users (org_id, user_id)
);

-- Computer's names that somebody has looked at, and that say nothing: a device that introduces itself like that isn't offered again.
CREATE TABLE signin_names_dismissed (
    org_id text        NOT NULL REFERENCES organizations,
    mac    macaddr     NOT NULL,
    set_by text        NOT NULL,
    set_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, mac),
    FOREIGN KEY (org_id, set_by) REFERENCES users (org_id, user_id)
);

-- Whether only the company's computers are joined to the domain. No row: nobody has answered yet.
CREATE TABLE whose_settings (
    org_id                 text        PRIMARY KEY REFERENCES organizations,
    only_company_computers boolean     NOT NULL,
    set_by                 text        NOT NULL,
    set_at                 timestamptz NOT NULL,
    FOREIGN KEY (org_id, set_by) REFERENCES users (org_id, user_id)
);

-- What the sign-ins say about each device. Nothing is worked out from this: it's for showing, and for telling what has changed.
CREATE TABLE device_whose (
    org_id     text        NOT NULL,
    device_id  text        NOT NULL,
    ownership  text        NOT NULL CHECK (ownership IN ('unknown', 'company', 'personal')),
    -- How many people use it: main, shared, early to say, or an adapter. Empty: nobody has signed in who counts.
    use        text        NOT NULL CHECK (use IN ('', 'main', 'shared', 'early', 'adapter')),
    -- The owner of a personal device, and the main user of any other. Empty: nobody. at_least: it may have been so before that,
    -- too, but those days are gone.
    person     text        NOT NULL,
    account    text        NOT NULL,
    since      date,
    at_least   boolean     NOT NULL,
    -- On how many of the days that count it was that person, and the day of the last one.
    points     integer     NOT NULL,
    days       integer     NOT NULL,
    last_at    timestamptz,
    -- The last computer that signed in with its own account, and how many share it if it's an adapter.
    computer   text        NOT NULL,
    proved_at  timestamptz,
    computers  integer     NOT NULL,
    -- They may be one that was set up again.
    maybe_anew boolean     NOT NULL,
    -- The policies of those days, as [{"server": "", "name": ""}]. If all are for personal devices, it's personal, unless it's barred.
    policies   jsonb       NOT NULL,
    barred     boolean     NOT NULL,
    -- It would be personal, but for a sign-in that wasn't stored.
    unsure     boolean     NOT NULL,
    changed_at timestamptz NOT NULL,
    -- A main user has a name, and what several people or computers share isn't anybody's.
    CHECK (CASE use WHEN 'main' THEN person <> '' AND account <> '' WHEN 'early' THEN (person = '') = (account = '') ELSE person = '' AND account = '' END),
    PRIMARY KEY (org_id, device_id),
    FOREIGN KEY (org_id, device_id) REFERENCES devices
);

-- What people say, over what the sign-ins say. The device is the one that it was at the time, as with device_fact_choices.
CREATE TABLE device_whose_choices (
    org_id    text        NOT NULL,
    device_id text        NOT NULL,
    fact      text        NOT NULL CHECK (fact IN ('ownership', 'person')),
    -- company or personal, or the name of a person.
    value     text        NOT NULL CHECK (value <> '' AND length(value) <= 512),
    -- The person's account, if it's one that has signed in.
    person    text        NOT NULL DEFAULT '',
    chosen_by text        NOT NULL,
    chosen_at timestamptz NOT NULL,
    -- Somebody has taken it back for the device that this one was a part of then. It counts again if they're taken apart, but only if
    -- that was after they became one.
    set_aside boolean     NOT NULL DEFAULT false,
    set_aside_at timestamptz CHECK ((set_aside_at IS NOT NULL) = set_aside),
    PRIMARY KEY (org_id, device_id, fact),
    CHECK (fact <> 'ownership' OR value IN ('company', 'personal')),
    FOREIGN KEY (org_id, device_id) REFERENCES devices,
    FOREIGN KEY (org_id, chosen_by) REFERENCES users (org_id, user_id)
);
CREATE VIEW device_whose_choices_now WITH (security_invoker = true) AS
SELECT DISTINCT ON (d.org_id, d.device_id, c.fact) d.org_id, d.device_id, c.fact, c.value, c.person, c.chosen_by, c.chosen_at
FROM devices d
JOIN device_whose_choices c ON c.org_id = d.org_id AND (c.device_id = d.device_id
    OR c.device_id IN (SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = d.org_id AND a.new_device_id = d.device_id))
WHERE NOT c.set_aside
ORDER BY d.org_id, d.device_id, c.fact, c.device_id = d.device_id DESC, c.chosen_at DESC, c.device_id;

-- Whose it is and who has it, as people see it. If somebody has only said whose it is, the person still comes from the sign-ins.
CREATE VIEW device_whose_now WITH (security_invoker = true) AS
SELECT d.org_id, d.device_id, coalesce(o.value, w.ownership, 'unknown') AS ownership, o.value IS NOT NULL AS ownership_chosen,
    coalesce(p.value, w.account, '') AS account, CASE WHEN p.value IS NOT NULL THEN p.person ELSE coalesce(w.person, '') END AS person, p.value IS NOT NULL AS person_chosen
FROM devices d
LEFT JOIN device_whose w ON w.org_id = d.org_id AND w.device_id = d.device_id
LEFT JOIN device_whose_choices_now o ON o.org_id = d.org_id AND o.device_id = d.device_id AND o.fact = 'ownership'
LEFT JOIN device_whose_choices_now p ON p.org_id = d.org_id AND p.device_id = d.device_id AND p.fact = 'person'
WHERE w.device_id IS NOT NULL OR o.value IS NOT NULL OR p.value IS NOT NULL;

-- A server goes with all that it sent. Its foreign keys do that, and this remembers where something is missing now.
-- +goose StatementBegin
CREATE FUNCTION signins_taken_away() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- What came in since the last run isn't in signin_seen yet.
    INSERT INTO public.signin_taken (org_id, mac, taken_at)
        SELECT OLD.org_id, m.mac, now() FROM (
            SELECT mac FROM public.signin_seen WHERE org_id = OLD.org_id AND server_id = OLD.server_id AND kind <> 'hint'
            UNION SELECT mac FROM public.signin_days WHERE org_id = OLD.org_id AND server_id = OLD.server_id AND kind <> 'hint') m
        ORDER BY m.mac
        ON CONFLICT (org_id, mac) DO UPDATE SET taken_at = EXCLUDED.taken_at;
    RETURN OLD;
END $$;
-- +goose StatementEnd
CREATE TRIGGER signins_taken_away BEFORE DELETE ON signin_servers FOR EACH ROW EXECUTE FUNCTION signins_taken_away();
-- While two devices have one MAC address, in two address spaces, nobody can tell whose its sign-ins are, so they aren't stored. Once only
-- one has it, because the other one was deleted or they were merged, those are missing.
-- It goes by who had an address before the whole statement: a merge moves all of a device's addresses at once, and one that the device had in
-- two address spaces was nobody else's. A function that's STABLE sees just that. And where no address moves, as with nearly all that eyes send,
-- it isn't even asked.
CREATE FUNCTION had_another(p_org text, p_mac macaddr, p_device text) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (SELECT 1 FROM public.device_macs d WHERE d.org_id = p_org AND d.mac = p_mac AND d.device_id <> p_device)
$$;
-- +goose StatementBegin
CREATE FUNCTION signins_shared_until_now() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO public.signin_taken (org_id, mac, taken_at)
        SELECT OLD.org_id, OLD.mac, now() WHERE EXISTS (SELECT 1 FROM public.signin_servers s WHERE s.org_id = OLD.org_id)
        ON CONFLICT (org_id, mac) DO UPDATE SET taken_at = EXCLUDED.taken_at;
    RETURN NULL;
END $$;
-- +goose StatementEnd
GRANT EXECUTE ON FUNCTION had_another TO panoptes_app;
CREATE TRIGGER signins_shared_until_deleted AFTER DELETE ON device_macs FOR EACH ROW
    WHEN (had_another(OLD.org_id, OLD.mac, OLD.device_id)) EXECUTE FUNCTION signins_shared_until_now();
CREATE TRIGGER signins_shared_until_moved AFTER UPDATE OF device_id ON device_macs FOR EACH ROW
    WHEN (OLD.device_id <> NEW.device_id AND had_another(OLD.org_id, OLD.mac, OLD.device_id)) EXECUTE FUNCTION signins_shared_until_now();

-- People's days don't go by age any more, so they mustn't be in the way of whoever looks for what does.
DROP INDEX signin_days_age;
CREATE INDEX signin_days_age ON signin_days (last_at) WHERE kind <> 'person';
-- For the hourly run, which goes through all days since the last one.
CREATE INDEX signin_days_seen ON signin_days (org_id, last_at);

GRANT SELECT, INSERT, UPDATE, DELETE ON signin_seen, whose_runs, signin_taken, signin_policies, signin_accounts, signin_names_dismissed, whose_settings, device_whose, device_whose_choices TO panoptes_app;
GRANT SELECT ON device_whose_choices_now, device_whose_now TO panoptes_app;

-- Somebody who says whose a device is wants to keep it.
-- Starts from: function:is_kept 643ad69ca46a
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION is_kept(p_org text, p_device text) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT EXISTS (SELECT 1 FROM devices d WHERE d.org_id = p_org AND d.device_id = p_device AND (d.known OR d.notes <> '' OR d.kind = 'infrastructure'))
        OR EXISTS (SELECT 1 FROM single_approvals a WHERE a.org_id = p_org AND a.device_id = p_device)
        OR EXISTS (SELECT 1 FROM device_tags t WHERE t.org_id = p_org AND t.device_id = p_device)
        OR EXISTS (SELECT 1 FROM device_names n WHERE n.org_id = p_org AND n.device_id = p_device AND n.source = 'user')
        -- Merged with another one, or split off from it.
        OR EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = p_org AND m.device_id = p_device AND m.by_hand)
        -- One that's in the settings, whether or not anybody reads it. Before it has answered for the first time, that
        -- only shows by its address, as long as it's still in service.
        OR EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = p_org AND i.device_id = p_device)
        OR EXISTS (SELECT 1 FROM bindings b JOIN infrastructure_devices i ON i.org_id = b.org_id AND i.address_space_id = b.address_space_id AND i.address = b.ip
            WHERE b.org_id = p_org AND b.device_id = p_device AND b.closed_at IS NULL AND i.device_id IS NULL AND i.out_of_service_at IS NULL AND i.displaced_at IS NULL)
        OR EXISTS (
            SELECT 1 FROM (SELECT p_device AS id UNION ALL SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = p_org AND a.new_device_id = p_device) x
            WHERE EXISTS (SELECT 1 FROM device_type_choices c WHERE c.org_id = p_org AND c.device_id = x.id)
                -- Unless somebody has left it to the rules again since. device_fact_choices_now says the same.
                OR EXISTS (SELECT 1 FROM device_fact_choices c WHERE c.org_id = p_org AND c.device_id = x.id AND (c.device_id = p_device OR NOT c.set_aside))
                -- A rule match alone says nothing. An explicit refusal does.
                OR EXISTS (SELECT 1 FROM tag_rule_exceptions e JOIN tag_rules r USING (org_id, rule_id)
                    WHERE e.org_id = p_org AND e.device_id = x.id AND r.deleted_at IS NULL)
                -- Somebody has said whose it is, or who has it, and hasn't taken that back since. What the sign-ins say by themselves
                -- keeps nothing.
                OR EXISTS (SELECT 1 FROM device_whose_choices c WHERE c.org_id = p_org AND c.device_id = x.id AND NOT c.set_aside)
                -- Scanned differently from others, or not at all.
                OR EXISTS (SELECT 1 FROM enrichment_settings e WHERE e.org_id = p_org AND e.device_id = x.id)
                -- Somebody has said that a port is really its own.
                OR EXISTS (SELECT 1 FROM own_ports o WHERE o.org_id = p_org AND o.device_id = x.id)
                -- Somebody has decided about pictures of its screen or its camera.
                OR EXISTS (SELECT 1 FROM picture_choices p WHERE p.org_id = p_org AND p.device_id = x.id)
                OR EXISTS (SELECT 1 FROM vuln_suppressions v WHERE v.org_id = p_org AND v.device_id = x.id AND v.ended_at IS NULL))
$$;
-- +goose StatementEnd

-- If another device has the same MAC address, nobody can tell which of the two a sign-in from before that was on. If it was the deleted one,
-- its computer would make somebody's telephone the company's for good. So they go, as signin_days has it already, and the mark in signin_taken stays:
-- it isn't known whose the other device is until somebody signs in on it again.
INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
    ('signin_seen', 'goes', 0, 't.mac IN (SELECT mac FROM macs)', ''),
    ('signin_taken', 'goes', 0, 't.mac IN (SELECT mac FROM alone)', ''),
    ('signin_names_dismissed', 'goes', 0, 't.mac IN (SELECT mac FROM alone)', ''),
    ('device_whose', 'goes', 0, 't.device_id IN (SELECT device_id FROM parts)', ''),
    ('device_whose_choices', 'goes', 0, 't.device_id IN (SELECT device_id FROM parts)', '');

-- +goose Down
DELETE FROM device_stores WHERE table_name IN ('signin_seen', 'signin_taken', 'signin_names_dismissed', 'device_whose', 'device_whose_choices');
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION is_kept(p_org text, p_device text) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT EXISTS (SELECT 1 FROM devices d WHERE d.org_id = p_org AND d.device_id = p_device AND (d.known OR d.notes <> '' OR d.kind = 'infrastructure'))
        OR EXISTS (SELECT 1 FROM single_approvals a WHERE a.org_id = p_org AND a.device_id = p_device)
        OR EXISTS (SELECT 1 FROM device_tags t WHERE t.org_id = p_org AND t.device_id = p_device)
        OR EXISTS (SELECT 1 FROM device_names n WHERE n.org_id = p_org AND n.device_id = p_device AND n.source = 'user')
        -- Merged with another one, or split off from it.
        OR EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = p_org AND m.device_id = p_device AND m.by_hand)
        -- One that's in the settings, whether or not anybody reads it. Before it has answered for the first time, that
        -- only shows by its address.
        OR EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = p_org AND i.device_id = p_device)
        OR EXISTS (SELECT 1 FROM bindings b JOIN infrastructure_devices i ON i.org_id = b.org_id AND i.address_space_id = b.address_space_id AND i.address = b.ip
            WHERE b.org_id = p_org AND b.device_id = p_device AND b.closed_at IS NULL AND i.device_id IS NULL)
        OR EXISTS (
            SELECT 1 FROM (SELECT p_device AS id UNION ALL SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = p_org AND a.new_device_id = p_device) x
            WHERE EXISTS (SELECT 1 FROM device_type_choices c WHERE c.org_id = p_org AND c.device_id = x.id)
                -- Unless somebody has left it to the rules again since. device_fact_choices_now says the same.
                OR EXISTS (SELECT 1 FROM device_fact_choices c WHERE c.org_id = p_org AND c.device_id = x.id AND (c.device_id = p_device OR NOT c.set_aside))
                -- A rule match alone says nothing. An explicit refusal does.
                OR EXISTS (SELECT 1 FROM tag_rule_exceptions e JOIN tag_rules r USING (org_id, rule_id)
                    WHERE e.org_id = p_org AND e.device_id = x.id AND r.deleted_at IS NULL)
                -- Scanned differently from others, or not at all.
                OR EXISTS (SELECT 1 FROM enrichment_settings e WHERE e.org_id = p_org AND e.device_id = x.id)
                -- Somebody has said that a port is really its own.
                OR EXISTS (SELECT 1 FROM own_ports o WHERE o.org_id = p_org AND o.device_id = x.id)
                -- Somebody has decided about pictures of its screen or its camera.
                OR EXISTS (SELECT 1 FROM picture_choices p WHERE p.org_id = p_org AND p.device_id = x.id)
                OR EXISTS (SELECT 1 FROM vuln_suppressions v WHERE v.org_id = p_org AND v.device_id = x.id AND v.ended_at IS NULL))
$$;
-- +goose StatementEnd
DROP INDEX signin_days_seen;
DROP INDEX signin_days_age;
CREATE INDEX signin_days_age ON signin_days (last_at);
DROP TRIGGER signins_shared_until_deleted ON device_macs;
DROP TRIGGER signins_shared_until_moved ON device_macs;
DROP FUNCTION signins_shared_until_now();
DROP FUNCTION had_another(text, macaddr, text);
DROP TRIGGER signins_taken_away ON signin_servers;
DROP FUNCTION signins_taken_away();
DROP VIEW device_whose_now, device_whose_choices_now;
DROP TABLE device_whose_choices, device_whose, whose_settings, signin_names_dismissed, signin_accounts, signin_policies, signin_taken, whose_runs, signin_seen;
