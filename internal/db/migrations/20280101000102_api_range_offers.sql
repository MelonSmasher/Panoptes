-- Networks that routers know, and that somebody doesn't want to be offered as ranges any more.

-- +goose Up
CREATE TABLE range_offer_dismissals (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    cidr             cidr        NOT NULL,
    dismissed_by     text        NOT NULL DEFAULT '', -- the user's ID
    dismissed_at     timestamptz NOT NULL,
    PRIMARY KEY (org_id, address_space_id, cidr),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces ON DELETE CASCADE
);
GRANT SELECT, INSERT, DELETE ON range_offer_dismissals TO panoptes_app;

-- +goose Down
DROP TABLE range_offer_dismissals;
