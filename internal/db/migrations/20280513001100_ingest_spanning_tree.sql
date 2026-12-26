-- Spanning tree state per switch and per port.

-- +goose Up

ALTER TABLE infrastructure_state
    ADD COLUMN stp_bridge_mac                   macaddr,
    ADD COLUMN stp_root_mac                     macaddr,
    ADD COLUMN stp_root_priority                integer CHECK (stp_root_priority BETWEEN 0 AND 65535),
    ADD COLUMN stp_root_infrastructure_device_id text,
    ADD COLUMN stp_is_root                      boolean NOT NULL DEFAULT false,
    ADD COLUMN stp_root_port                    text    NOT NULL DEFAULT '',
    ADD COLUMN stp_topology_changed_at          timestamptz,
    ADD COLUMN stp_topology_changes             bigint,
    ADD COLUMN stp_multiple_trees               boolean NOT NULL DEFAULT false,
    ADD COLUMN stp_read_at                      timestamptz,
    ADD COLUMN stp_checked_at                   timestamptz,
    ADD CONSTRAINT infrastructure_state_stp_root_fkey
        FOREIGN KEY (org_id, stp_root_infrastructure_device_id)
        REFERENCES infrastructure_devices (org_id, infrastructure_device_id)
        ON DELETE SET NULL (stp_root_infrastructure_device_id);

-- Current spanning tree state of each port (including LAGs). Survives brief absences such as a
-- stack member restarting, and is pruned with port_states after history expires.
CREATE TABLE stp_port_states (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    port                     text        NOT NULL,
    state                    text        NOT NULL CHECK (state IN ('disabled', 'blocking', 'listening', 'learning', 'forwarding', 'broken', 'unknown')),
    since                    timestamptz NOT NULL,
    is_root_port             boolean     NOT NULL DEFAULT false,
    first_read               timestamptz NOT NULL,
    missing_since            timestamptz,
    PRIMARY KEY (org_id, infrastructure_device_id, port),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
) WITH (fillfactor = 80);

GRANT SELECT, INSERT, UPDATE, DELETE ON stp_port_states TO panoptes_app;

-- +goose Down
DROP TABLE stp_port_states;
ALTER TABLE infrastructure_state
    DROP CONSTRAINT infrastructure_state_stp_root_fkey,
    DROP COLUMN stp_checked_at,
    DROP COLUMN stp_read_at,
    DROP COLUMN stp_multiple_trees,
    DROP COLUMN stp_topology_changes,
    DROP COLUMN stp_topology_changed_at,
    DROP COLUMN stp_root_port,
    DROP COLUMN stp_is_root,
    DROP COLUMN stp_root_infrastructure_device_id,
    DROP COLUMN stp_root_priority,
    DROP COLUMN stp_root_mac,
    DROP COLUMN stp_bridge_mac;
