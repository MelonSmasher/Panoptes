-- +goose Up

-- The addresses that eyes say their own computers have, in their heartbeats. It's what an eye says about itself, and an
-- eye can be in the wrong hands. So it can keep something from an address, or be a reason to ask a person, and an eye
-- is never given anything for it. No rows for an eye: nobody knows.
CREATE TABLE eye_addresses (
    org_id        text        NOT NULL,
    eye_id        text        NOT NULL,
    interface     text        NOT NULL,
    ip            inet        NOT NULL CHECK (masklen(ip) = CASE family(ip) WHEN 4 THEN 32 ELSE 128 END),
    prefix_length integer     NOT NULL CHECK (prefix_length BETWEEN 0 AND 128),
    up            boolean     NOT NULL,
    containers    boolean     NOT NULL, -- it leads to containers on that computer, and to no network
    since         timestamptz NOT NULL, -- when the eye first said so
    PRIMARY KEY (org_id, eye_id, interface, ip),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);
CREATE INDEX eye_addresses_ip ON eye_addresses (org_id, ip);
GRANT SELECT, INSERT, DELETE ON eye_addresses TO panoptes_app;

-- +goose Down
DROP TABLE eye_addresses;
