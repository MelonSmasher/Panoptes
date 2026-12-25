-- +goose Up

-- Who made a token, so that whoever shuts somebody out sees what of theirs still opens something. It's NULL
-- if a command on the server made it, or if it's from before this was written down.
ALTER TABLE enrollment_tokens ADD COLUMN created_by text, ADD CONSTRAINT enrollment_tokens_created_by FOREIGN KEY (org_id, created_by) REFERENCES users;
ALTER TABLE worker_tokens ADD COLUMN created_by text, ADD CONSTRAINT worker_tokens_created_by FOREIGN KEY (org_id, created_by) REFERENCES users;
GRANT UPDATE (created_by) ON enrollment_tokens, worker_tokens TO panoptes_app;

-- +goose Down
ALTER TABLE worker_tokens DROP COLUMN created_by;
ALTER TABLE enrollment_tokens DROP COLUMN created_by;
