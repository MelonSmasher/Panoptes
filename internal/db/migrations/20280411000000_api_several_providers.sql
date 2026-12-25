-- +goose Up

-- The providers of single sign-on that there are or were. Who somebody is doesn't depend on this: that's the
-- issuer and what it calls them, in users and in sign_on_waiting. A provider's ID only says which settings
-- somebody has gone out with. The rows stay, so that no ID ever means another provider.
CREATE TABLE sign_on_providers (
    org_id      text        NOT NULL REFERENCES organizations,
    provider_id text        NOT NULL CHECK (provider_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    issuer      text        NOT NULL CHECK (char_length(issuer) BETWEEN 1 AND 500),
    -- Its settings are in files on the host. The api adds the row when somebody first goes there.
    from_files  boolean     NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    removed_at  timestamptz,
    PRIMARY KEY (org_id, provider_id)
);
CREATE UNIQUE INDEX sign_on_providers_issuer ON sign_on_providers (org_id, issuer) WHERE removed_at IS NULL;
GRANT SELECT, INSERT ON sign_on_providers TO panoptes_app;

-- Which provider somebody has gone to. The version before leaves it out, and trips without it end as expired.
ALTER TABLE sign_on_trips
    ADD COLUMN provider_id text,
    ADD CONSTRAINT sign_on_trips_provider FOREIGN KEY (org_id, provider_id) REFERENCES sign_on_providers;

-- Set to the same time as disabled_at if it was the provider that shut somebody out, and not an
-- administrator. Any other time means nothing. So if the version before enables somebody and disables them
-- again, without knowing this column, it's the administrator who did it.
ALTER TABLE users ADD COLUMN shut_out_at timestamptz;
GRANT UPDATE (shut_out_at) ON users TO panoptes_app;

-- +goose Down
ALTER TABLE users DROP COLUMN shut_out_at;
ALTER TABLE sign_on_trips DROP COLUMN provider_id;
DROP TABLE sign_on_providers;
