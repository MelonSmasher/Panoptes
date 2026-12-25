-- Browsers make up a UUID as a host name for each call over WebRTC. Those aren't taken for a computer's name any
-- more, so the ones that are there go as well. The index follows when the devices are seen again.

-- +goose Up
DELETE FROM device_names WHERE source = 'mdns' AND name ~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\.local$';

-- +goose Down
SELECT 1;
