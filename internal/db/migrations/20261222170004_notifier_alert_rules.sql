-- +goose Up

-- Saved searches that people want to hear about. internal/notifier/rules runs them.
CREATE TABLE alert_rules (
    org_id          text        NOT NULL REFERENCES organizations,
    rule_id         text        NOT NULL CHECK (rule_id ~ '^[A-Za-z0-9_-]{1,59}$'), -- behind rule_, it's a trigger
    name            text        NOT NULL CHECK (name <> ''),
    search_id       text        NOT NULL,
    -- new: tell about each match once. every_time: tell again as long as it's still seen.
    mode            text        NOT NULL CHECK (mode IN ('new', 'every_time')),
    repeat_every    interval    NOT NULL DEFAULT '24 hours' CHECK (repeat_every BETWEEN '1 hour' AND '30 days'),
    enabled         boolean     NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),

    -- The rest is what came of it. tried_at is when its search was last tried: NULL has it run right
    -- away. checked_at is when it last worked, and checked_query what the search was then. If that
    -- isn't the search any more, or it's NULL, what matches next is where the rule starts, and no
    -- news.
    tried_at        timestamptz,
    checked_at      timestamptz,
    checked_query   text,
    matches         integer     NOT NULL DEFAULT 0,
    last_matched_at timestamptz,
    problem         text        NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, rule_id),
    -- Deleting a search that a rule uses fails, and so does making it private.
    FOREIGN KEY (org_id, search_id) REFERENCES saved_searches
);
CREATE UNIQUE INDEX alert_rules_name ON alert_rules (org_id, lower(name));
CREATE INDEX alert_rules_search ON alert_rules (org_id, search_id);

-- What a rule leaves alone.
CREATE TABLE alert_rule_ignored (
    org_id  text    NOT NULL,
    rule_id text    NOT NULL,
    ip      inet    NOT NULL CHECK (masklen(ip) = CASE family(ip) WHEN 4 THEN 32 ELSE 128 END),
    port    integer NOT NULL CHECK (port BETWEEN 0 AND 65535), -- 0: all of them, and the device itself
    note    text    NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, rule_id, ip, port),
    FOREIGN KEY (org_id, rule_id) REFERENCES alert_rules ON DELETE CASCADE
);

-- What a rule's search has found: the devices, or if it's about services, those. The ignored ones
-- are here too.
CREATE TABLE alert_rule_matches (
    org_id     text        NOT NULL,
    rule_id    text        NOT NULL,
    device_id  text        NOT NULL,
    place      text        NOT NULL, -- which service, or '' for the device
    -- When people were last told, or would have been if it had been news.
    told_at    timestamptz NOT NULL,
    -- When the search first didn't find it any more. NULL: it does. That way, a look that finds
    -- what the last one did writes nothing here.
    gone_at    timestamptz,
    PRIMARY KEY (org_id, rule_id, device_id, place),
    FOREIGN KEY (org_id, rule_id) REFERENCES alert_rules ON DELETE CASCADE
);

GRANT SELECT, INSERT, DELETE, UPDATE (name, search_id, mode, repeat_every, enabled, updated_at,
    tried_at, checked_at, checked_query, matches, last_matched_at, problem) ON alert_rules TO panoptes_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON alert_rule_ignored, alert_rule_matches TO panoptes_app;

-- +goose Down
DROP TABLE alert_rule_matches;
DROP TABLE alert_rule_ignored;
DROP TABLE alert_rules;
