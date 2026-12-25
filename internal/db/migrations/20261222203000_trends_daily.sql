-- +goose Up

-- How many devices there were, day by day. internal/trends counts them, and its comment says how.
-- Days are in UTC. A day that nobody counted has no rows, and that isn't the same as 0.

-- The days that were counted. The rows below are from the same moment.
CREATE TABLE trend_days (
    org_id     text        NOT NULL REFERENCES organizations,
    day        date        NOT NULL,
    counted_at timestamptz NOT NULL,
    -- It was counted after its end. From then on, nothing here changes.
    complete   boolean     NOT NULL,
    -- The eyes that were offline for a part of it: [{"eye": "…", "site": "…", "minutes": 90}].
    -- eye_outages forgets them long before this table does.
    outages    jsonb       NOT NULL DEFAULT '[]',
    PRIMARY KEY (org_id, day)
);

-- The built-in series. One row has all values of a series on a day.
CREATE TABLE trend_counts (
    org_id text    NOT NULL,
    series text    NOT NULL, -- such as vendor
    day    date    NOT NULL,
    counts jsonb   NOT NULL, -- {"Example Corp": 12}
    -- There were too many values. The smallest are missing.
    cut    boolean NOT NULL,
    PRIMARY KEY (org_id, series, day),
    FOREIGN KEY (org_id, day) REFERENCES trend_days ON DELETE CASCADE
);

-- The saved searches that somebody wants to have counted.
CREATE TABLE trend_searches (
    org_id     text        NOT NULL,
    search_id  text        NOT NULL,
    filters    text[]      NOT NULL, -- what to break it down by
    -- When somebody last asked for it. If it was counted before that, it's due.
    changed_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, search_id),
    FOREIGN KEY (org_id, search_id) REFERENCES saved_searches ON DELETE CASCADE
);

-- What the search was, from which day on. The numbers of other days are about something else.
CREATE TABLE trend_search_queries (
    org_id     text NOT NULL,
    search_id  text NOT NULL,
    day        date NOT NULL,
    normalized text NOT NULL,
    PRIMARY KEY (org_id, search_id, day),
    FOREIGN KEY (org_id, search_id) REFERENCES trend_searches ON DELETE CASCADE
);

-- The same as the other two for the searches. They have a time of their own, because they're
-- counted by the search index, which can be down.
CREATE TABLE trend_search_counts (
    org_id     text        NOT NULL,
    search_id  text        NOT NULL,
    filter     text        NOT NULL, -- '': how many devices it found, as {"devices": 12}
    day        date        NOT NULL,
    counted_at timestamptz NOT NULL,
    complete   boolean     NOT NULL,
    counts     jsonb       NOT NULL,
    cut        boolean     NOT NULL,
    PRIMARY KEY (org_id, search_id, filter, day),
    FOREIGN KEY (org_id, search_id) REFERENCES trend_searches ON DELETE CASCADE
);

GRANT SELECT, INSERT, UPDATE, DELETE ON trend_days, trend_counts, trend_searches, trend_search_queries, trend_search_counts TO panoptes_app;

-- +goose Down
DROP TABLE trend_search_counts;
DROP TABLE trend_search_queries;
DROP TABLE trend_searches;
DROP TABLE trend_counts;
DROP TABLE trend_days;
