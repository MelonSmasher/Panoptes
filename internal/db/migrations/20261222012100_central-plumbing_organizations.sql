-- The business that owns the installation. There's one per installation, but every row,
-- subject and document carries its org_id.
--
-- Conventions for every table, checked by TestIntegrationSchemaConventions:
--   * org_id comes first in the primary key and in every foreign key, so a row can never
--     point into another organization
--   * identifiers are ULIDs in text columns (db.NewID); every one is a single NATS
--     subject token
--   * the migration that creates a table grants panoptes_app exactly what it needs on it

-- +goose Up
CREATE TABLE organizations (
    org_id     text        PRIMARY KEY CHECK (org_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    name       text        NOT NULL CHECK (name <> ''),
    created_at timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE (name) ON organizations TO panoptes_app;

-- +goose Down
DROP TABLE organizations;
