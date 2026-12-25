-- +goose Up

-- For asking whether a device is one that a switch or a router lists as its own interface. There are few of those.
CREATE INDEX infrastructure_claims_listed ON infrastructure_claims (org_id, mac) WHERE listed_ip IS NOT NULL;

-- +goose Down
DROP INDEX infrastructure_claims_listed;
