-- +goose Up

-- A token can be for an eye that's already there, to give it new keys. Enrolling with it
-- replaces the old ones. Any other token makes a new eye, so whoever holds one can't take
-- over an eye that exists.
ALTER TABLE enrollment_tokens
    ADD COLUMN eye_id text,
    ADD CONSTRAINT enrollment_tokens_eye FOREIGN KEY (org_id, eye_id) REFERENCES eyes,
    ADD CONSTRAINT enrollment_tokens_used_by_its_eye CHECK (eye_id IS NULL OR used_by_eye_id IS NULL OR used_by_eye_id = eye_id);

-- +goose Down
ALTER TABLE enrollment_tokens
    DROP CONSTRAINT enrollment_tokens_used_by_its_eye,
    DROP CONSTRAINT enrollment_tokens_eye,
    DROP COLUMN eye_id;
