-- What each web page is, going by its title, its application, and whether it asks for a password. A change counts once two
-- scans in a row have seen it, so that a page that's being updated or has a bad day is no news.

-- +goose Up
-- Only the summaries wait for the outcome of a multipart run.
ALTER TABLE enrichment_runs ADD COLUMN pages jsonb;
CREATE INDEX enrichment_runs_pages ON enrichment_runs USING gin (pages jsonb_path_ops) WHERE pages IS NOT NULL;

CREATE TABLE web_pages (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL,
    port             integer     NOT NULL CHECK (port BETWEEN 1 AND 65535), -- over TCP
    device_id        text        NOT NULL,
    -- What it is: {"title": "…", "app": "…", "rule": "…", "login": true}. app is missing if nobody can tell.
    page             jsonb       NOT NULL,
    -- Since when, and when it was last seen like this.
    since            timestamptz NOT NULL,
    last_seen        timestamptz NOT NULL,
    screenshot_id    text,
    -- What the last scan saw instead, and which job that was from. NULL: nothing else.
    other            jsonb,
    other_job_id     text,
    other_at         timestamptz,
    other_shot_id    text,
    -- What it was before, and until when.
    before           jsonb,
    before_until     timestamptz,
    before_shot_id   text,
    before_event_id  text,
    changed_at       timestamptz,
    PRIMARY KEY (org_id, address_space_id, ip, port),
    FOREIGN KEY (org_id, device_id) REFERENCES devices ON DELETE CASCADE
);
CREATE INDEX web_pages_device ON web_pages (org_id, device_id);
CREATE INDEX web_pages_last_seen ON web_pages (org_id, last_seen);
GRANT SELECT, INSERT, UPDATE, DELETE ON web_pages TO panoptes_app;

CREATE INDEX web_pages_screenshot_id ON web_pages (org_id, screenshot_id) WHERE screenshot_id IS NOT NULL;
CREATE INDEX web_pages_before_shot_id ON web_pages (org_id, before_shot_id) WHERE before_shot_id IS NOT NULL;
CREATE INDEX web_pages_other_shot_id ON web_pages (org_id, other_shot_id) WHERE other_shot_id IS NOT NULL;
CREATE INDEX web_pages_before_event_id ON web_pages (org_id, before_event_id) WHERE before_event_id IS NOT NULL;
-- A device's rows go with it when it's deleted. See the README.
-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
            ('web_pages', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$) ON CONFLICT DO NOTHING;
    END IF;
END $do$;
-- +goose StatementEnd

-- +goose Down
DELETE FROM device_stores WHERE table_name='web_pages';
DROP TABLE web_pages;
ALTER TABLE enrichment_runs DROP COLUMN pages;
