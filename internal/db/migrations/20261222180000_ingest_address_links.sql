-- +goose Up

-- Where an address was last proven to be: the link on which it answered a probe. It's only kept
-- for addresses that are in no range, because a range says by itself where its addresses are.
CREATE TABLE address_links (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL,
    -- The interface of an eye, or a network that several of them are on.
    link             text        NOT NULL,
    answered_at      timestamptz NOT NULL,
    PRIMARY KEY (org_id, address_space_id, ip),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces
);
CREATE INDEX address_links_age ON address_links (org_id, answered_at);
GRANT SELECT, INSERT, UPDATE, DELETE ON address_links TO panoptes_app;

-- +goose Down
DROP TABLE address_links;
