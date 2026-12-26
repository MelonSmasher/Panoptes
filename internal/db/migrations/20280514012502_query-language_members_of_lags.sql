-- +goose Up

-- Finds the members of a LAG. Without it, asking about one port reads all of its switch's interfaces, and the search index asks
-- about the port of every device.
CREATE INDEX infrastructure_interfaces_lag ON infrastructure_interfaces (org_id, infrastructure_device_id, lag) WHERE lag IS NOT NULL;

-- +goose Down
DROP INDEX infrastructure_interfaces_lag;
