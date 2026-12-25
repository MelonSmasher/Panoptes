-- +goose Up

-- A device can have so much software that comparing all of it takes minutes. It gets a turn at a time then, and
-- goes to the end of the queue after each. A round is over once every service has had its turn since the
-- device was last put in here.
ALTER TABLE vuln_queue
    -- The stamp under which the round goes on. If it's another one than the row's, something has changed, and all
    -- of the services have to be compared again.
    ADD COLUMN round      bigint,
    -- The services come in the order of vuln_place. The round has begun after the first of these, and has got to
    -- the second. The next round goes on from there, so that every service has a turn in the end, however often
    -- something changes.
    ADD COLUMN round_from text NOT NULL DEFAULT '',
    ADD COLUMN round_at   text NOT NULL DEFAULT '';

-- The devices that took much work, and until when that counts. They let the others go first.
CREATE TABLE vuln_spent (
    org_id    text        NOT NULL,
    device_id text        NOT NULL,
    until     timestamptz NOT NULL,
    PRIMARY KEY (org_id, device_id)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON vuln_spent TO panoptes_app;

-- +goose Down
DROP TABLE vuln_spent;
ALTER TABLE vuln_queue DROP COLUMN round_at, DROP COLUMN round_from, DROP COLUMN round;
