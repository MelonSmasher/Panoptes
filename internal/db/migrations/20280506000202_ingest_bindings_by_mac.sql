-- Which addresses a MAC address has now. Every two minutes, the server looks for signs of the switches that aren't read, by each
-- of their MAC addresses.

-- +goose Up
SET LOCAL lock_timeout = '3s';
CREATE INDEX bindings_open_mac ON bindings (org_id, mac) WHERE closed_at IS NULL;

-- +goose Down
DROP INDEX bindings_open_mac;
