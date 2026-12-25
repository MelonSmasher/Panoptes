-- +goose Up

-- Every minute, somebody looks for the uploads of all organizations that have run out.
CREATE INDEX enrichment_uploads_expiry ON enrichment_uploads (expires_at);
DROP INDEX enrichment_uploads_age;

-- +goose Down
CREATE INDEX enrichment_uploads_age ON enrichment_uploads (org_id, expires_at);
DROP INDEX enrichment_uploads_expiry;
