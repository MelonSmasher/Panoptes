-- +goose Up

-- What eyes have overheard lately, once for each stretch of time: which MAC used an address, which
-- name a device gave itself, and which switch a port said it belongs to. Any device can say such
-- things as often as it likes, so only the first one in a stretch counts, and only so many different
-- ones for each subject. What somebody else said about a DHCP client, and didn't count, is here too.
CREATE TABLE overheard (
    org_id   text        NOT NULL,
    eye_id   text        NOT NULL,
    kind     text        NOT NULL CHECK (kind IN ('user', 'name', 'chassis', 'refused')),
    -- The address, whose name of which kind it is, or the port's MAC.
    subject  text        NOT NULL,
    stretch  timestamptz NOT NULL, -- when it began
    said     text        NOT NULL, -- the MAC, the name, or the switch's MAC
    PRIMARY KEY (org_id, eye_id, kind, subject, stretch, said),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);
CREATE INDEX overheard_age ON overheard (org_id, stretch);
GRANT SELECT, INSERT, DELETE ON overheard TO panoptes_app;

-- +goose Down
DROP TABLE overheard;
