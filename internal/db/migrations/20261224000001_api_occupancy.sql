-- +goose Up

-- How many ports are open at each address, for all addresses at once. The table itself is large,
-- because it has what every service answered.
CREATE INDEX active_services_ports ON active_services (org_id, address_space_id, ip, generation);

-- The services that answer without a login, to find the databases among them.
CREATE INDEX active_services_open ON active_services (org_id, protocol, product) INCLUDE (address_space_id, ip, generation) WHERE access = 'open';

-- +goose Down
DROP INDEX active_services_open;
DROP INDEX active_services_ports;
