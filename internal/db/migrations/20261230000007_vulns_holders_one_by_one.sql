-- +goose Up

-- The same as before, but the device is looked up for each binding. As a join, Postgres could start with every
-- device of the organization for each service, and did, as long as it had no statistics: after a restore,
-- that took two minutes for 20,000 services.
CREATE OR REPLACE VIEW service_holders WITH (security_invoker = true) AS
    SELECT b.org_id, b.address_space_id, b.ip, b.generation, b.device_id, b.closed_at
    FROM bindings b
    WHERE b.device_id IS NOT NULL AND (b.closed_at IS NOT NULL OR NOT b.contested) AND (
        SELECT d.status = 'stale' OR b.closed_at IS NULL AND d.status = 'active' FROM devices d WHERE d.org_id = b.org_id AND d.device_id = b.device_id);

-- +goose Down
CREATE OR REPLACE VIEW service_holders WITH (security_invoker = true) AS
    SELECT b.org_id, b.address_space_id, b.ip, b.generation, b.device_id, b.closed_at
    FROM bindings b JOIN devices d USING (org_id, device_id)
    WHERE b.closed_at IS NULL AND NOT b.contested AND d.status IN ('active', 'stale') OR b.closed_at IS NOT NULL AND d.status = 'stale';
