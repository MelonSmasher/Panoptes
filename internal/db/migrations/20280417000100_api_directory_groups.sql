-- +goose Up

-- Who decides about somebody's role: an administrator, or the groups that they're in. The version before doesn't look at it.
ALTER TABLE users ADD COLUMN role_by text NOT NULL DEFAULT 'hand' CHECK (role_by IN ('hand', 'group')),
    -- The permanent ID of the group that gave it, for when that one doesn't give it any more.
    ADD COLUMN role_group text;
GRANT UPDATE (role_by, role_group) ON users TO panoptes_app;

-- The real hash of what somebody has made whom a group had made an administrator, and doesn't any more. It isn't in paused_hash,
-- because the version before has whatever is there go on as soon as the directory says that they're still there. That one only
-- finds a random hash. With both, this one is the real one.
ALTER TABLE lookup_keys ADD COLUMN admin_hash bytea UNIQUE CHECK (octet_length(admin_hash) = 32);
ALTER TABLE enrollment_tokens ADD COLUMN admin_hash bytea UNIQUE CHECK (octet_length(admin_hash) = 32);
ALTER TABLE worker_tokens ADD COLUMN admin_hash bytea UNIQUE CHECK (octet_length(admin_hash) = 32);
GRANT UPDATE (admin_hash) ON lookup_keys, enrollment_tokens, worker_tokens TO panoptes_app;

-- The last answer that gives somebody a lower role than they have. The next one in a row counts, for as much as both say.
-- It isn't in sign_on_checks, or the version before would take it for one that they're out.
CREATE TABLE sign_on_lower_roles (
    org_id      text        NOT NULL,
    user_id     text        NOT NULL,
    said_at     timestamptz NOT NULL,
    role        text        NOT NULL, -- empty if none of their groups gives one
    group_id    text        NOT NULL,
    group_name  text        NOT NULL,
    subject     text        NOT NULL,
    provider_id text        NOT NULL,
    revision    bigint      NOT NULL,
    PRIMARY KEY (org_id, user_id),
    FOREIGN KEY (org_id, user_id) REFERENCES users
);
GRANT SELECT, INSERT, UPDATE, DELETE ON sign_on_lower_roles TO panoptes_app;

-- +goose Down
DROP TABLE sign_on_lower_roles;
-- Nobody would know any more why these pause, so they're over for good.
UPDATE lookup_keys SET revoked_at = now() WHERE admin_hash IS NOT NULL AND revoked_at IS NULL;
UPDATE enrollment_tokens SET revoked_at = now() WHERE admin_hash IS NOT NULL AND revoked_at IS NULL;
UPDATE worker_tokens SET revoked_at = now() WHERE admin_hash IS NOT NULL AND revoked_at IS NULL;
ALTER TABLE worker_tokens DROP COLUMN admin_hash;
ALTER TABLE enrollment_tokens DROP COLUMN admin_hash;
ALTER TABLE lookup_keys DROP COLUMN admin_hash;
ALTER TABLE users DROP COLUMN role_group, DROP COLUMN role_by;
