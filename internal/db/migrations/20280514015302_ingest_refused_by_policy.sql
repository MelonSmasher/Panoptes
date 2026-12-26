-- +goose Up
-- Which of the server's policies it was, by the name that its administrator gave it. Empty if none fits, or if the server didn't say.
ALTER TABLE signin_refusals ADD COLUMN policy text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE signin_refusals DROP COLUMN policy;
