-- If a worker suddenly finds ports closed on several devices, something may be shutting it out, and answering in their
-- place. So those closings wait for another look.

-- +goose Up
CREATE TABLE doubted_closings (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL,
    transport        text        NOT NULL,
    port             integer     NOT NULL,
    device_id        text        NOT NULL,
    -- Who found it closed, with which job, and when: for the first time, and last.
    worker_id        text        NOT NULL,
    job_id           text        NOT NULL,
    first_at         timestamptz NOT NULL,
    at               timestamptz NOT NULL,
    -- held: the port still counts as open. Otherwise it was closed, and is only here to be counted.
    held             boolean     NOT NULL,
    -- It was closed before there were several, and has to come back.
    back             boolean     NOT NULL DEFAULT false,
    -- People have heard that it closed.
    told             boolean     NOT NULL,
    PRIMARY KEY (org_id, address_space_id, ip, transport, port),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces ON DELETE CASCADE,
    FOREIGN KEY (org_id, device_id) REFERENCES devices ON DELETE CASCADE
);
CREATE INDEX doubted_closings_worker ON doubted_closings (org_id, worker_id, at);
CREATE INDEX doubted_closings_device ON doubted_closings (org_id, device_id);
GRANT SELECT, INSERT, UPDATE, DELETE ON doubted_closings TO panoptes_app;

-- +goose Down
DROP TABLE doubted_closings;
