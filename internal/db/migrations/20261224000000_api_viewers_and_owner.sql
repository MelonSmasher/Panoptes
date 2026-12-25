-- +goose Up

-- Viewers can see everything, and change nothing but their own private searches and their password. A
-- member is called an editor in the web UI.
ALTER TABLE users DROP CONSTRAINT users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('viewer', 'member', 'admin'));

-- The owner is an administrator whom no other one can shut out, so that somebody always gets in. Only a
-- command on the server makes another one.
ALTER TABLE users ADD COLUMN owner boolean NOT NULL DEFAULT false;
-- Until now, all administrators were equal. The one who has been there longest is it, if they still come.
UPDATE users u SET owner = true FROM (
    SELECT DISTINCT ON (org_id) org_id, user_id FROM users WHERE role = 'admin' AND disabled_at IS NULL
    ORDER BY org_id, coalesce(last_signed_in_at > now() - interval '90 days', false) DESC, created_at, user_id COLLATE "C") o
WHERE u.org_id = o.org_id AND u.user_id = o.user_id;
ALTER TABLE users ADD CONSTRAINT users_owner_gets_in CHECK (NOT owner OR role = 'admin' AND disabled_at IS NULL AND password_hash IS NOT NULL);
CREATE UNIQUE INDEX users_owner ON users (org_id) WHERE owner;
GRANT UPDATE (owner) ON users TO panoptes_app;

-- +goose Down
DROP INDEX users_owner;
ALTER TABLE users DROP CONSTRAINT users_owner_gets_in, DROP COLUMN owner;
-- Nobody gets to do more by this.
UPDATE users SET role = 'member', disabled_at = coalesce(disabled_at, now()) WHERE role = 'viewer';
ALTER TABLE users DROP CONSTRAINT users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('member', 'admin'));
