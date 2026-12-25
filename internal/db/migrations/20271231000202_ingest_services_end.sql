-- Services that are announced over mDNS end by themselves now, like all others: when nobody has announced
-- them for a day although their eye was listening. Until now only the eye noticed that they had gone, and
-- it doesn't if it's started again meanwhile.

-- +goose Up
UPDATE passive_services SET expires_at = last_seen + interval '24 hours' WHERE protocol = 'mdns' AND expires_at IS NULL;

-- +goose Down
UPDATE passive_services SET expires_at = NULL WHERE protocol = 'mdns';
