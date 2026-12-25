-- +goose Up

-- A collector can fail for one of an eye's ranges and work for the others. Then there's no stretch
-- for the collector as a whole, but one for each range where it works, with the network as it was
-- then. An empty range_id means everywhere.
ALTER TABLE eye_watches
    ADD COLUMN range_id text NOT NULL DEFAULT '',
    ADD COLUMN address_space_id text,
    ADD COLUMN cidr cidr,
    ADD CHECK (CASE range_id WHEN '' THEN num_nonnulls(address_space_id, cidr) = 0 ELSE num_nulls(address_space_id, cidr) = 0 END),
    DROP CONSTRAINT eye_watches_pkey,
    ADD PRIMARY KEY (org_id, eye_id, method, range_id, watched_from);
DROP INDEX eye_watches_current;
CREATE UNIQUE INDEX eye_watches_current ON eye_watches (org_id, eye_id, method, range_id) WHERE NOT ended;

-- +goose Down
DELETE FROM eye_watches WHERE range_id <> '';
DROP INDEX eye_watches_current;
ALTER TABLE eye_watches
    DROP CONSTRAINT eye_watches_pkey,
    ADD PRIMARY KEY (org_id, eye_id, method, watched_from),
    DROP COLUMN range_id,
    DROP COLUMN address_space_id,
    DROP COLUMN cidr;
CREATE UNIQUE INDEX eye_watches_current ON eye_watches (org_id, eye_id, method) WHERE NOT ended;
