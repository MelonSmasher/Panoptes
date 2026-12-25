-- Neighbors that a switch of Extreme's only hears over the Extreme Discovery Protocol.

-- +goose Up
ALTER TABLE infrastructure_neighbors DROP CONSTRAINT infrastructure_neighbors_protocol_check,
    ADD CONSTRAINT infrastructure_neighbors_protocol_check CHECK (protocol IN ('lldp', 'cdp', 'edp'));

-- +goose Down
DELETE FROM infrastructure_neighbors WHERE protocol = 'edp';
ALTER TABLE infrastructure_neighbors DROP CONSTRAINT infrastructure_neighbors_protocol_check,
    ADD CONSTRAINT infrastructure_neighbors_protocol_check CHECK (protocol IN ('lldp', 'cdp'));
