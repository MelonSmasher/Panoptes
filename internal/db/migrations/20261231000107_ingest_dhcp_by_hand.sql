-- People can put a DHCP server on a segment's allowlist before anybody has heard of it.
-- The version before takes a server without these times for one that it has heard once more, and counts on.

-- +goose Up
ALTER TABLE dhcp_servers ALTER COLUMN first_seen DROP NOT NULL, ALTER COLUMN last_seen DROP NOT NULL,
    -- Only somebody can have put one there that hasn't been heard.
    ADD CONSTRAINT dhcp_servers_heard CHECK ((first_seen IS NULL) = (last_seen IS NULL) AND (allowed OR first_seen IS NOT NULL));

-- +goose Down
DELETE FROM dhcp_servers WHERE first_seen IS NULL;
ALTER TABLE dhcp_servers DROP CONSTRAINT dhcp_servers_heard, ALTER COLUMN first_seen SET NOT NULL, ALTER COLUMN last_seen SET NOT NULL;
