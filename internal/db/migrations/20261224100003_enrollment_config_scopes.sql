-- What each version of an eye's config let it look at. What an eye sends can be from up to a week ago, and
-- counts only if its config of that time allowed it. The configs themselves are sealed, and only the newest
-- few stay.

-- +goose Up
CREATE TABLE eye_config_scopes (
    org_id     text        NOT NULL,
    eye_id     text        NOT NULL,
    -- The first version with this scope. It's also that of the ones after it, up to the next one here.
    version    bigint      NOT NULL CHECK (version > 0),
    -- An EyeConfig with nothing but that in it: see Scope in internal/enroll. It has no secrets.
    scope      bytea       NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, eye_id, version),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);
GRANT SELECT, INSERT, DELETE ON eye_config_scopes TO panoptes_app;

-- +goose Down
DROP TABLE eye_config_scopes;
