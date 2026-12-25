-- +goose Up

-- How much more each eye may send. It fills up again over time. Times here are when the message
-- bus received something, which stays the same however often that's delivered.
CREATE TABLE eye_allowances (
    org_id    text             NOT NULL,
    eye_id    text             NOT NULL,
    -- For an eye that needs other limits than the settings say: how much it may send at once, and
    -- how much more every hour, in bytes.
    at_once   bigint           CHECK (at_once > 0),
    per_hour  bigint           CHECK (per_hour > 0),
    -- What's left. NULL: it has sent nothing yet.
    bytes     double precision,
    filled_at timestamptz,
    PRIMARY KEY (org_id, eye_id),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes,
    CHECK ((bytes IS NULL) = (filled_at IS NULL))
);

-- The stretches of time in which an eye had nothing left. All that the bus received from it in one
-- of them is dropped, however often it's delivered.
CREATE TABLE eye_pauses (
    org_id       text        NOT NULL,
    eye_id       text        NOT NULL,
    paused_from  timestamptz NOT NULL,
    paused_until timestamptz NOT NULL,
    PRIMARY KEY (org_id, eye_id, paused_from),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes,
    CHECK (paused_until > paused_from)
);

-- The messages that have been charged for and that the bus could still deliver again, so that
-- nobody is charged twice.
CREATE TABLE eye_charges (
    org_id      text   NOT NULL,
    eye_id      text   NOT NULL,
    received_ns bigint NOT NULL,
    -- A hash of the message.
    message     bigint NOT NULL,
    seq         bigint NOT NULL, -- in the stream
    PRIMARY KEY (org_id, eye_id, received_ns, message),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);
CREATE INDEX eye_charges_seq ON eye_charges (org_id, seq);

GRANT SELECT, INSERT, UPDATE ON eye_allowances TO panoptes_app;
GRANT SELECT, INSERT, DELETE ON eye_pauses, eye_charges TO panoptes_app;
GRANT UPDATE ON collection_gaps TO panoptes_app;

-- +goose Down
REVOKE UPDATE ON collection_gaps FROM panoptes_app;
DROP TABLE eye_charges;
DROP TABLE eye_pauses;
DROP TABLE eye_allowances;
