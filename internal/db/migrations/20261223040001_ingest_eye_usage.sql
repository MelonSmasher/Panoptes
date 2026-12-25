-- +goose Up

-- What each of an eye's allowances was charged in an hour, for the last day or two, to tell people
-- before it runs out.
CREATE TABLE eye_usage (
    org_id text             NOT NULL,
    eye_id text             NOT NULL,
    pool   text             NOT NULL,
    hour   timestamptz      NOT NULL, -- by the message bus
    bytes  double precision NOT NULL,
    PRIMARY KEY (org_id, eye_id, pool, hour),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);
GRANT SELECT, INSERT, UPDATE, DELETE ON eye_usage TO panoptes_app;

-- When people were last told that an allowance is being used up faster than it should.
ALTER TABLE eye_allowances ADD COLUMN noticed_at timestamptz;

-- +goose Down
ALTER TABLE eye_allowances DROP COLUMN noticed_at;
DROP TABLE eye_usage;
