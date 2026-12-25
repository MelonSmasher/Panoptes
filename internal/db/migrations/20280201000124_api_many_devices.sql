-- +goose Up

-- A change that somebody made to many devices at once, and what it takes to undo it.
CREATE TABLE device_batches (
    org_id   text        NOT NULL,
    batch_id text        NOT NULL,
    user_id  text        NOT NULL,
    made_at  timestamptz NOT NULL,
    what     text        NOT NULL CHECK (what IN ('tagged', 'untagged', 'known', 'not_known')),
    tag      text        NOT NULL DEFAULT '', -- as somebody wrote it
    devices  integer     NOT NULL CHECK (devices > 0), -- how many it really changed
    -- The one that this one took back. It can't be taken back itself.
    undoes   text,
    PRIMARY KEY (org_id, batch_id),
    UNIQUE (org_id, undoes),
    FOREIGN KEY (org_id, user_id) REFERENCES users,
    FOREIGN KEY (org_id, undoes) REFERENCES device_batches,
    CHECK ((what IN ('tagged', 'untagged')) = (tag <> ''))
);
CREATE INDEX device_batches_made ON device_batches (org_id, made_at);

-- What it changed about each of them, for as long as it can be undone. There's no row for a device that was like
-- that already.
CREATE TABLE device_batch_changes (
    org_id    text    NOT NULL,
    batch_id  text    NOT NULL,
    device_id text    NOT NULL,
    -- The tags that came or went, as they're written on this device. There are none if the change was about
    -- "known", and then it was the other way round before.
    tags      text[]  NOT NULL DEFAULT '{}',
    -- Which devices were part of it, and how often people had said that it's one with another, or two, or had taken
    -- that back. If that's different later, it isn't the same device any more.
    parts     text[]  NOT NULL,
    decisions integer NOT NULL,
    PRIMARY KEY (org_id, batch_id, device_id),
    FOREIGN KEY (org_id, batch_id) REFERENCES device_batches ON DELETE CASCADE,
    FOREIGN KEY (org_id, device_id) REFERENCES devices ON DELETE CASCADE
);
CREATE INDEX device_batch_changes_device ON device_batch_changes (org_id, device_id);

ALTER TABLE device_edits
    ADD COLUMN batch_id text,
    -- Which tags came or went, in lower case. NULL: it isn't known.
    ADD COLUMN tags     text[],
    ADD FOREIGN KEY (org_id, batch_id) REFERENCES device_batches;

GRANT SELECT, INSERT ON device_batches TO panoptes_app;
GRANT SELECT, INSERT, DELETE ON device_batch_changes TO panoptes_app;

-- +goose Down
ALTER TABLE device_edits DROP COLUMN batch_id, DROP COLUMN tags;
DROP TABLE device_batch_changes;
DROP TABLE device_batches;
