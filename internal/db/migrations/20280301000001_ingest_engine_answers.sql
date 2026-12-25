-- +goose Up

-- Which addresses of the management networks have answered when an eye asked for their SNMPv3 engine, by eye. Nobody has
-- signed that: whoever is at an address can say anything, and devices that only have SNMPv2c answer too. So it says
-- that there's something to ask, and which eye gets there, and nothing about which device it is.
CREATE TABLE engine_answers (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL CHECK (family(ip) = 4 AND masklen(ip) = 32),
    eye_id           text        NOT NULL,
    engine_id        bytea       NOT NULL,
    boots            bigint      NOT NULL,
    -- When the engine started, by what it said and the eye's clock.
    started_at       timestamptz NOT NULL,
    -- When it answered for the first and for the last time.
    first_at         timestamptz NOT NULL,
    answered_at      timestamptz NOT NULL,
    PRIMARY KEY (org_id, address_space_id, ip, eye_id),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces,
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
) WITH (fillfactor = 80);
GRANT SELECT, INSERT, UPDATE, DELETE ON engine_answers TO panoptes_app;

-- +goose Down
DROP TABLE engine_answers;
