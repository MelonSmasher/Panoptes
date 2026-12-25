-- +goose Up

-- Keep the last confirmed VLAN apart from the current displayed VLAN so that an unknown VLAN
-- (vlan = 0) stays unknown everywhere while still detecting a real VLAN change once known again.
ALTER TABLE locations
    ADD COLUMN last_known_vlan integer CHECK (last_known_vlan IS NULL OR last_known_vlan BETWEEN 1 AND 4094),
    ADD COLUMN last_known_vlan_at timestamptz,
    ADD CONSTRAINT locations_last_known_vlan_pair CHECK ((last_known_vlan IS NULL) = (last_known_vlan_at IS NULL));

-- +goose Down
ALTER TABLE locations
    DROP CONSTRAINT locations_last_known_vlan_pair,
    DROP COLUMN last_known_vlan_at,
    DROP COLUMN last_known_vlan;
