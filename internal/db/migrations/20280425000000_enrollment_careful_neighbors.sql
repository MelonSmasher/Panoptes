-- What somebody has said about the neighbors that some devices can't be asked for safely: over EDP on Extreme's switches, and
-- over LLDP on Cisco's. See internal/snmp/careful.go.

-- +goose Up
ALTER TABLE infrastructure_snmp
    -- Empty: as the eye sees fit. anyway: even where that can harm the device. never: not at all.
    ADD COLUMN careful_neighbors text NOT NULL DEFAULT '' CHECK (careful_neighbors IN ('', 'anyway', 'never'));
GRANT UPDATE (careful_neighbors) ON infrastructure_snmp TO panoptes_app;

-- +goose Down
ALTER TABLE infrastructure_snmp DROP COLUMN careful_neighbors;
