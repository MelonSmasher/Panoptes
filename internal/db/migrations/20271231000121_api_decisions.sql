-- What people have decided about which devices are one, and which are two.

-- +goose Up
CREATE TABLE device_decisions (
    org_id          text        NOT NULL REFERENCES organizations,
    decision_id     text        NOT NULL,
    kind            text        NOT NULL CHECK (kind IN ('merge', 'split', 'apart')),
    -- merge: the one that stayed. split: the one that something was split off from. apart: one of the two.
    device_id       text        NOT NULL,
    -- merge: the one that became part of it. split: the new one. apart: the other one.
    other_device_id text        NOT NULL,
    -- What the other one was called.
    other_name      text        NOT NULL DEFAULT '',
    -- merge and split: what the other one had, or got, as an identity.SplitOff. Its addresses are the ones
    -- that it had without a MAC address.
    had             jsonb,
    -- merge: when and where the one that stayed had been seen before, as an identity.Past.
    past            jsonb,
    -- merge: what people had said about each until then, and what came of it, to put it back:
    -- {"device": {"name": "", "tags": [], "notes": "", "known": false, "type": ""}, "other": {...}, "merged": {...}}
    said            jsonb,
    decided_by      text        NOT NULL,
    decided_at      timestamptz NOT NULL,
    undone_by       text,
    undone_at       timestamptz,
    PRIMARY KEY (org_id, decision_id),
    FOREIGN KEY (org_id, device_id) REFERENCES devices,
    FOREIGN KEY (org_id, other_device_id) REFERENCES devices,
    FOREIGN KEY (org_id, decided_by) REFERENCES users,
    FOREIGN KEY (org_id, undone_by) REFERENCES users,
    CHECK (device_id <> other_device_id),
    CHECK ((had IS NULL) = (kind = 'apart')),
    CHECK ((said IS NULL) = (kind <> 'merge')),
    CHECK ((past IS NULL) = (kind <> 'merge')),
    CHECK ((undone_at IS NULL) = (undone_by IS NULL))
);
CREATE INDEX device_decisions_device ON device_decisions (org_id, device_id) WHERE undone_at IS NULL;
CREATE INDEX device_decisions_other ON device_decisions (org_id, other_device_id) WHERE undone_at IS NULL;
GRANT SELECT, INSERT, UPDATE (undone_by, undone_at) ON device_decisions TO panoptes_app;

-- For finding the devices that call themselves the same, with a domain or without one.
CREATE INDEX device_names_short ON device_names (org_id, lower(split_part(name, '.', 1)));

-- +goose Down
DROP INDEX device_names_short;
DROP TABLE device_decisions;
