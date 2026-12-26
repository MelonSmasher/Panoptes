-- Every switch is asked once an hour how its ports are doing, unless somebody has said that it isn't to be. It was off for all of them until
-- that had been tried on real ones.
-- +goose Up
SET LOCAL lock_timeout = '3s';
ALTER TABLE infrastructure_snmp ALTER COLUMN port_health SET DEFAULT true;
UPDATE infrastructure_snmp SET port_health = true WHERE NOT port_health;
-- The eyes go by their configs, and those don't have it yet. Whoever is marked like this gets a new one.
UPDATE eyes e SET config_incomplete_since = coalesce(e.config_incomplete_since, now())
    WHERE EXISTS (SELECT 1 FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id) WHERE d.org_id = e.org_id AND d.poller_eye_id = e.eye_id);

-- +goose Down
SET LOCAL lock_timeout = '3s';
-- What's on stays on. The version before knows it too, and somebody can turn it off.
ALTER TABLE infrastructure_snmp ALTER COLUMN port_health SET DEFAULT false;
