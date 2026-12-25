-- +goose Up

-- Where each eye is to look, and until when it was: its ranges, the IPv6 networks on the same
-- links, and the switches it reads. While that lasts, an eye that can't be heard may come back and
-- show who's still there. After that, nobody waits for it. The rows stay for good: something can
-- still be open that was seen from there last.
CREATE TABLE watch_posts (
    org_id           text        NOT NULL,
    post_id          text        NOT NULL,
    -- Whose evidence it's about: the eye, or the polled device that the eye reads.
    reporter         text        NOT NULL,
    eye_id           text        NOT NULL,
    -- NULL for a polled device.
    range_id         text,
    address_space_id text,
    cidr             cidr,
    -- An IPv6 network on the link of the range, by where its addresses answered.
    on_link          boolean     NOT NULL DEFAULT false,
    -- NULL: it may always have been so.
    posted_from      timestamptz,
    -- NULL while it lasts.
    posted_until     timestamptz,
    PRIMARY KEY (org_id, post_id),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes,
    CHECK ((range_id IS NULL) = (cidr IS NULL) AND (cidr IS NULL) = (address_space_id IS NULL)),
    CHECK (posted_until >= posted_from)
);
CREATE UNIQUE INDEX watch_posts_current ON watch_posts (org_id, reporter, range_id, address_space_id, cidr) NULLS NOT DISTINCT WHERE posted_until IS NULL;
CREATE INDEX watch_posts_eye ON watch_posts (org_id, eye_id);

-- When an eye left the last devices behind that only it had seen, so that it's told once.
CREATE TABLE eye_last_watches (
    org_id  text        NOT NULL,
    eye_id  text        NOT NULL,
    left_at timestamptz NOT NULL,
    devices integer     NOT NULL,
    PRIMARY KEY (org_id, eye_id, left_at),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);
GRANT SELECT, INSERT, UPDATE ON watch_posts, eye_last_watches TO panoptes_app;

-- While a device is stale: the eyes that had seen it last, if it's stale because nobody is left to
-- look for it. Empty if somebody looked, and didn't find it.
ALTER TABLE devices ADD COLUMN unwatched_by text[] NOT NULL DEFAULT '{}';

ALTER TABLE passive_service_history DROP CONSTRAINT passive_service_history_end_reason_check,
    ADD CONSTRAINT passive_service_history_end_reason_check CHECK (end_reason IN ('goodbye', 'unanswered', 'expired', 'replaced', 'unwatched'));

-- +goose Down
UPDATE passive_service_history SET end_reason = 'expired' WHERE end_reason = 'unwatched';
ALTER TABLE passive_service_history DROP CONSTRAINT passive_service_history_end_reason_check,
    ADD CONSTRAINT passive_service_history_end_reason_check CHECK (end_reason IN ('goodbye', 'unanswered', 'expired', 'replaced'));
ALTER TABLE devices DROP COLUMN unwatched_by;
DROP TABLE eye_last_watches;
DROP TABLE watch_posts;
