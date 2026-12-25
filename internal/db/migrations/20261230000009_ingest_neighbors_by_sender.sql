-- +goose Up

-- Who sent the frame that says so. One device can call itself something else each time, so it only gets a few
-- of these rows.
ALTER TABLE eye_neighbors ADD COLUMN sender macaddr;

-- +goose Down
ALTER TABLE eye_neighbors DROP COLUMN sender;
