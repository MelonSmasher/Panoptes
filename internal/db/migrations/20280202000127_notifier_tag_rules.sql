-- +goose Up

-- Tags that devices get by themselves: everything that a search finds has one. internal/notifier/autotags runs them.
-- These tags are never in device_tags. A device with one of those is kept for ever, because a person has said something
-- about it.
CREATE TABLE tag_rules (
    org_id      text        NOT NULL REFERENCES organizations,
    rule_id     text        NOT NULL CHECK (rule_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    tag         text        NOT NULL CHECK (char_length(tag) BETWEEN 1 AND 100),
    query       text        NOT NULL, -- as somebody typed it
    normalized  text        NOT NULL,
    enabled     boolean     NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    -- When somebody last changed what it does.
    updated_at  timestamptz NOT NULL DEFAULT now(),
    -- Somebody has deleted it. It goes once no device has its tag any more, which can take a moment.
    deleted_at  timestamptz,

    -- The rest is what came of it. tried_at is when its search was last tried, and NULL has it run right away.
    -- checked_at is when it last worked: only time in which somebody looked counts for a tag that goes.
    tried_at    timestamptz,
    checked_at  timestamptz,
    -- Since it was changed, every device that it doesn't find any more has lost the tag.
    settled     boolean     NOT NULL DEFAULT false,
    problem     text        NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, rule_id)
);

-- The devices that have a rule's tag.
CREATE TABLE tag_rule_matches (
    org_id    text        NOT NULL,
    rule_id   text        NOT NULL,
    device_id text        NOT NULL,
    since     timestamptz NOT NULL,
    -- For how many seconds the search has looked for it and not found it.
    missed    integer     NOT NULL DEFAULT 0 CHECK (missed >= 0),
    PRIMARY KEY (org_id, rule_id, device_id),
    FOREIGN KEY (org_id, rule_id) REFERENCES tag_rules ON DELETE CASCADE,
    FOREIGN KEY (org_id, device_id) REFERENCES devices ON DELETE CASCADE
);
CREATE INDEX tag_rule_matches_device ON tag_rule_matches (org_id, device_id);

-- The devices that never get a rule's tag, because somebody has said so.
CREATE TABLE tag_rule_exceptions (
    org_id      text        NOT NULL,
    rule_id     text        NOT NULL,
    device_id   text        NOT NULL,
    excepted_by text        NOT NULL,
    excepted_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, rule_id, device_id),
    FOREIGN KEY (org_id, rule_id) REFERENCES tag_rules ON DELETE CASCADE,
    FOREIGN KEY (org_id, device_id) REFERENCES devices ON DELETE CASCADE,
    FOREIGN KEY (org_id, excepted_by) REFERENCES users
);
CREATE INDEX tag_rule_exceptions_device ON tag_rule_exceptions (org_id, device_id);

GRANT SELECT, INSERT, UPDATE, DELETE ON tag_rules, tag_rule_matches, tag_rule_exceptions TO panoptes_app;

-- +goose Down
DROP TABLE tag_rule_exceptions;
DROP TABLE tag_rule_matches;
DROP TABLE tag_rules;
