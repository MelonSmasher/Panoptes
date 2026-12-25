-- +goose Up

-- Who answered first at the address that a device is polled at, by what others saw. It never changes: what's
-- next to it may be one of the device's interfaces, so otherwise it could be moved along to take others in.
ALTER TABLE infrastructure_state ADD COLUMN answered_mac macaddr;

-- +goose Down
ALTER TABLE infrastructure_state DROP COLUMN answered_mac;
