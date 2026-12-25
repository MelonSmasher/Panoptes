-- +goose Up

-- Another record of the same switch: somebody has added it again after it went out of service, and says that it's one.
-- This one stays out of service. What was read under it keeps its ID, so whoever wants the history of a switch reads
-- that of its parts too (inventory.SameSwitch). It's always the record that's in use, and never another part. Taking it
-- back only has to clear this.
ALTER TABLE infrastructure_devices
    ADD COLUMN same_as text,
    ADD CONSTRAINT infrastructure_devices_same FOREIGN KEY (org_id, same_as) REFERENCES infrastructure_devices ON DELETE CASCADE,
    ADD CONSTRAINT infrastructure_devices_part CHECK (same_as IS NULL OR out_of_service_at IS NOT NULL AND same_as <> infrastructure_device_id);
CREATE INDEX infrastructure_devices_parts ON infrastructure_devices (org_id, same_as) WHERE same_as IS NOT NULL;
GRANT UPDATE (same_as) ON infrastructure_devices TO panoptes_app;

-- +goose Down
ALTER TABLE infrastructure_devices DROP COLUMN same_as;
