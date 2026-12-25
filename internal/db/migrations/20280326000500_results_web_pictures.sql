-- Whether a job lets a worker take pictures of web pages. That's once a day, so the next jobs of the same device go by it.

-- +goose Up
ALTER TABLE enrichment_jobs ADD COLUMN web_pictures boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE enrichment_jobs DROP COLUMN web_pictures;
