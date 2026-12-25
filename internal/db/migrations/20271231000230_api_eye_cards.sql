-- +goose Up

-- The MAC addresses that eyes say are their own computers', in their heartbeats. It's what an eye says about itself, and
-- an eye can be in the wrong hands. So it's a reason to ask a person whether some devices are one computer, for devices
-- in the eye's own surroundings, and nothing is merged by it. internal/api/same_device.go has the rules.
CREATE TABLE eye_cards (
    org_id   text        NOT NULL,
    eye_id   text        NOT NULL,
    mac      macaddr     NOT NULL,
    since    timestamptz NOT NULL, -- when the eye first said so
    PRIMARY KEY (org_id, eye_id, mac),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);
CREATE INDEX eye_cards_mac ON eye_cards (org_id, mac);
GRANT SELECT, INSERT, DELETE ON eye_cards TO panoptes_app;

-- +goose Down
DROP TABLE eye_cards;
