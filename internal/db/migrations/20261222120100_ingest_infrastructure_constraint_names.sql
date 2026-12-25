-- +goose Up

-- What the api turns into messages that people can act on needs a name that doesn't change.
ALTER TABLE infrastructure_devices RENAME CONSTRAINT infrastructure_devices_org_id_address_space_id_address_key TO infrastructure_devices_one_per_address;
ALTER TABLE infrastructure_devices RENAME CONSTRAINT infrastructure_devices_org_id_name_key TO infrastructure_devices_one_per_name;

-- +goose Down
ALTER TABLE infrastructure_devices RENAME CONSTRAINT infrastructure_devices_one_per_name TO infrastructure_devices_org_id_name_key;
ALTER TABLE infrastructure_devices RENAME CONSTRAINT infrastructure_devices_one_per_address TO infrastructure_devices_org_id_address_space_id_address_key;
