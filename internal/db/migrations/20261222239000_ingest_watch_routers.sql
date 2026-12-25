-- +goose Up

-- The address space that a device was watched for. A router has a cache for each VRF, and when
-- one of them can't be read, nobody in it is quiet. '': all of them.
ALTER TABLE infrastructure_watches ADD COLUMN address_space_id text NOT NULL DEFAULT '';
ALTER TABLE infrastructure_watches DROP CONSTRAINT infrastructure_watches_pkey;
ALTER TABLE infrastructure_watches ADD PRIMARY KEY (org_id, infrastructure_device_id, method, address_space_id, watched_from);

-- +goose Down
DELETE FROM infrastructure_watches WHERE address_space_id <> '';
ALTER TABLE infrastructure_watches DROP CONSTRAINT infrastructure_watches_pkey;
ALTER TABLE infrastructure_watches DROP COLUMN address_space_id;
ALTER TABLE infrastructure_watches ADD PRIMARY KEY (org_id, infrastructure_device_id, method, watched_from);
