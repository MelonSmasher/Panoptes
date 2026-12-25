-- +goose Up

-- Messages of the bus that somebody has begun to work on again, after an earlier try that never
-- came to an end. A row goes away when the work does end, however it went. If the program is
-- brought down by the message, the row stays, and counts.
CREATE TABLE bus_attempts (
    org_id          text        NOT NULL,
    stream          text        NOT NULL,
    seq             bigint      NOT NULL,
    started         integer     NOT NULL,
    last_started_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, stream, seq)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON bus_attempts TO panoptes_app;

-- Messages that brought down whoever worked on them, for people to look into. Nobody works on
-- them any more. The organization is the one in the subject.
CREATE TABLE bus_set_aside (
    org_id       text        NOT NULL,
    stream       text        NOT NULL,
    seq          bigint      NOT NULL,
    set_aside_at timestamptz NOT NULL,
    subject      text        NOT NULL,
    message_id   text        NOT NULL,
    attempts     integer     NOT NULL,
    data         bytea       NOT NULL,
    PRIMARY KEY (org_id, stream, seq, set_aside_at)
);
CREATE INDEX bus_set_aside_age ON bus_set_aside (set_aside_at);
GRANT SELECT, INSERT, DELETE ON bus_set_aside TO panoptes_app;

-- +goose Down
DROP TABLE bus_set_aside;
DROP TABLE bus_attempts;
