-- Whether a phone or an access point is on the port where it announces itself is asked for each neighbor of every switch, whenever one
-- of them is read. A port can have hundreds of addresses, and this finds the one.
-- +goose Up
SET LOCAL lock_timeout = '3s';
CREATE INDEX forwarding_runs_port_mac ON forwarding_runs (org_id, infrastructure_device_id, port, mac);
DROP INDEX forwarding_runs_port;

-- +goose Down
SET LOCAL lock_timeout = '3s';
CREATE INDEX forwarding_runs_port ON forwarding_runs (org_id, infrastructure_device_id, port);
DROP INDEX forwarding_runs_port_mac;
