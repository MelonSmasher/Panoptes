-- +goose Up

-- Each scan of a device looks for the computers of a directory whose names lead to its addresses.
CREATE INDEX directory_computers_at ON directory_computers USING gin (dns_ips);

-- +goose Down
DROP INDEX directory_computers_at;
