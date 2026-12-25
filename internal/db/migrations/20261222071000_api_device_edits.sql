-- +goose Up

-- Who changed what about a device, for its timeline. The change's event says the rest, but
-- not who it was.
CREATE TABLE device_edits (
    org_id    text        NOT NULL,
    event_id  text        NOT NULL, -- of the device.updated event
    device_id text        NOT NULL,
    user_id   text        NOT NULL,
    edited_at timestamptz NOT NULL,
    fields    text[]      NOT NULL CHECK (cardinality(fields) > 0), -- such as {name,tags}
    PRIMARY KEY (org_id, event_id),
    FOREIGN KEY (org_id, device_id) REFERENCES devices,
    FOREIGN KEY (org_id, user_id) REFERENCES users
);
CREATE INDEX device_edits_device ON device_edits (org_id, device_id, edited_at);

GRANT SELECT, INSERT ON device_edits TO panoptes_app;

-- +goose Down
DROP TABLE device_edits;
