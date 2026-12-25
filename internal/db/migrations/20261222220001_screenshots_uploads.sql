-- +goose Up

-- What a worker may upload for a job, one file for each row. The worker gets a secret for it with the
-- job, which is all that it takes. A job can be done twice, so the secret stays good until it
-- expires, or until the file has been taken: that's when the results role has checked it, and moved
-- it to the blob store. There it's under the organization and upload_id.
CREATE TABLE enrichment_uploads (
    org_id      text        NOT NULL REFERENCES organizations,
    upload_id   text        NOT NULL,
    job_id      text        NOT NULL,
    secret_hash bytea       NOT NULL UNIQUE CHECK (octet_length(secret_hash) = 32), -- SHA-256
    max_bytes   integer     NOT NULL CHECK (max_bytes > 0),
    expires_at  timestamptz NOT NULL,
    -- NULL: nothing has arrived.
    uploaded_at timestamptz,
    -- NULL: it hasn't been taken.
    taken_at    timestamptz,
    PRIMARY KEY (org_id, upload_id)
);
CREATE INDEX enrichment_uploads_age ON enrichment_uploads (org_id, expires_at);
CREATE INDEX enrichment_uploads_job ON enrichment_uploads (org_id, job_id);

ALTER TABLE active_services
    -- The screenshot that belongs to the service, by its upload. What's in it is in the column
    -- service. NULL: there's none.
    ADD COLUMN screenshot_id text;
CREATE INDEX active_services_screenshot ON active_services (org_id, screenshot_id) WHERE screenshot_id IS NOT NULL;

GRANT SELECT, INSERT, DELETE, UPDATE (uploaded_at, taken_at) ON enrichment_uploads TO panoptes_app;

-- +goose Down
DROP INDEX active_services_screenshot;
ALTER TABLE active_services DROP COLUMN screenshot_id;
DROP TABLE enrichment_uploads;
