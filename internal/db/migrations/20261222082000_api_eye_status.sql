-- +goose Up

ALTER TABLE eye_heartbeats
    -- The whole heartbeat, a panoptes.eye.v1.Heartbeat. The other columns are what queries need
    -- of it.
    ADD COLUMN heartbeat           bytea,
    -- Since when the eye has gone by another config than the newest, without getting any closer.
    -- NULL: it hasn't.
    ADD COLUMN config_behind_since timestamptz;

-- A site can go, and nobody can enroll there any more.
ALTER TABLE enrollment_tokens
    DROP CONSTRAINT enrollment_tokens_org_id_site_id_fkey,
    ADD CONSTRAINT enrollment_tokens_org_id_site_id_fkey FOREIGN KEY (org_id, site_id) REFERENCES sites ON DELETE CASCADE;

-- For the events log, when it's narrowed down to a type that's rare.
CREATE INDEX events_type ON events (org_id, type, occurred_at);

-- +goose Down
DROP INDEX events_type;
ALTER TABLE enrollment_tokens
    DROP CONSTRAINT enrollment_tokens_org_id_site_id_fkey,
    ADD CONSTRAINT enrollment_tokens_org_id_site_id_fkey FOREIGN KEY (org_id, site_id) REFERENCES sites;
ALTER TABLE eye_heartbeats DROP COLUMN config_behind_since, DROP COLUMN heartbeat;
