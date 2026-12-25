-- +goose Up

-- How far an eye has told what it heard, by the times of its messages, and since when without a
-- long break. After an outage, an eye sends what it has kept, the oldest first. Until it's
-- through, that somebody isn't in there says nothing about now.
ALTER TABLE eye_reception ADD COLUMN heard_until timestamptz;
UPDATE eye_reception SET heard_until = last_received;
ALTER TABLE eye_reception ALTER COLUMN heard_until SET NOT NULL;

-- +goose Down
ALTER TABLE eye_reception DROP COLUMN heard_until;
