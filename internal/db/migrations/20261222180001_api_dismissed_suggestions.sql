-- +goose Up

-- Switches that somebody doesn't want to be suggested any more. Suggestions are worked out anew
-- every time, so this has what they were recognised by.
CREATE TABLE infrastructure_dismissals (
    org_id       text        NOT NULL REFERENCES organizations,
    dismissal_id text        NOT NULL,
    -- "mac <address>", "address <address space> <address>", or "name …" for a device that gave
    -- neither. See internal/api/suggestions.go.
    keys         text[]      NOT NULL CHECK (cardinality(keys) > 0),
    dismissed_by text        NOT NULL DEFAULT '', -- the user's ID
    dismissed_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, dismissal_id)
);
GRANT SELECT, INSERT, DELETE ON infrastructure_dismissals TO panoptes_app;

-- +goose Down
DROP TABLE infrastructure_dismissals;
