-- Which address of a device to show first is part of what's in the index. The ones with addresses in many
-- networks are routers and switches, so those that are polled are indexed again. Ingest does that when this
-- isn't their name.

-- +goose Up
UPDATE infrastructure_state SET indexed_name = '';

-- +goose Down
SELECT 1;
