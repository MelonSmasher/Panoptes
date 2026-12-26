-- A switch that keeps a forwarding table for each VLAN reports them one at a time. Keep the ones
-- that are waiting for the rest in the same bounded store as every other snapshot.
-- +goose Up
SET LOCAL lock_timeout = '3s';
ALTER TABLE infrastructure_snapshots ADD COLUMN vlan_round timestamptz;
CREATE INDEX waiting_vlans ON infrastructure_snapshots (org_id, received_at) WHERE vlan_round IS NOT NULL;
ALTER TABLE forwarding_polls ADD COLUMN vlan_round timestamptz;
ALTER TABLE infrastructure_interfaces ADD COLUMN lag_up boolean, ADD COLUMN lag_since timestamptz;
ALTER TABLE infrastructure_neighbors ADD COLUMN announced_since timestamptz;

-- +goose Down
SET LOCAL lock_timeout = '3s';
-- A down migration discards the marker used to finish a reading. Let ingest drain it first. It takes 20 minutes at most. Nobody
-- finishes those of a switch that's out of service.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM infrastructure_snapshots s JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
        WHERE s.vlan_round IS NOT NULL AND d.out_of_service_at IS NULL AND d.displaced_at IS NULL) THEN
        RAISE EXCEPTION 'Wait for ingest to finish the pending VLAN readings before rolling back';
    END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE infrastructure_neighbors DROP COLUMN announced_since;
ALTER TABLE infrastructure_interfaces DROP COLUMN lag_up, DROP COLUMN lag_since;
ALTER TABLE forwarding_polls DROP COLUMN vlan_round;
DROP INDEX waiting_vlans;
ALTER TABLE infrastructure_snapshots DROP COLUMN vlan_round;
