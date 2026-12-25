-- +goose Up
-- The list of hidden devices, the last one first. In a network with many visitors, most of all devices are hidden.
CREATE INDEX devices_hidden ON devices (org_id, status_at DESC, device_id) WHERE status = 'retired';

-- +goose Down
DROP INDEX devices_hidden;
