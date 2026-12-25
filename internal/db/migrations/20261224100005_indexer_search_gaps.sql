-- +goose Up

-- What the search index doesn't have of a device, though the database does. Only devices for which
-- that's so have a row. The indexer writes it, and people see it on the device's page.
CREATE TABLE search_gaps (
    org_id    text        NOT NULL,
    device_id text        NOT NULL,
    version   bigint      NOT NULL, -- of the device
    -- some: a document only holds so much, and the rest was left out.
    -- details: OpenSearch refused the document, and took it without services and names.
    -- all: it refused that too. The index has the device as it was before, or not at all.
    lacks     text        NOT NULL CHECK (lacks IN ('some', 'details', 'all')),
    services  integer     NOT NULL CHECK (services >= 0), -- how many are left out
    since     timestamptz NOT NULL,
    PRIMARY KEY (org_id, device_id),
    FOREIGN KEY (org_id, device_id) REFERENCES devices
);
GRANT SELECT, INSERT, UPDATE, DELETE ON search_gaps TO panoptes_app;

-- +goose Down
DROP TABLE search_gaps;
