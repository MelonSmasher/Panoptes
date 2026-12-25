-- Remember what classification the network's own evidence produces without any name or facts
-- that a person entered, so a user-given name never becomes a reason to send an SNMP login.
-- Always populated by the classifier; NULL only on pre-upgrade rows until Renew reclassifies them.

-- +goose Up
SET LOCAL lock_timeout = '3s';
ALTER TABLE device_types ADD COLUMN network_type text;

-- +goose Down
SET LOCAL lock_timeout = '3s';
ALTER TABLE device_types DROP COLUMN network_type;
