-- What a restore can't bring back, and the pages have to say.
--
-- The newest keys of an eye that has enrolled again since the backup aren't known, and the ones before them mustn't let anybody in. Then nobody has
-- shut it out: it only has to enroll once more. It's the same with workers.
--
-- If the login of a switch has changed since the backup, the database has the old one. If the switch was out of service at the backup, and somebody
-- has brought it back since, that one isn't sent.
--
-- It's the same with a management network: these are its logins that have changed since the backup, and its eyes that somebody has replaced since. What's
-- read there goes on, and nothing new is, until somebody has entered the login again or changed the network. outdated says whether there are any.
-- +goose Up
SET LOCAL lock_timeout = '3s';
ALTER TABLE eye_keys ADD COLUMN enrolled_again boolean NOT NULL DEFAULT false;
ALTER TABLE worker_keys ADD COLUMN enrolled_again boolean NOT NULL DEFAULT false;
ALTER TABLE infrastructure_snmp ADD COLUMN login_outdated boolean NOT NULL DEFAULT false;
GRANT UPDATE (login_outdated) ON infrastructure_snmp TO panoptes_app;
ALTER TABLE management_networks ADD COLUMN outdated_logins text[] NOT NULL DEFAULT '{}', ADD COLUMN outdated_eyes text[] NOT NULL DEFAULT '{}',
    ADD COLUMN outdated text NOT NULL GENERATED ALWAYS AS (CASE WHEN outdated_eyes <> '{}' THEN 'eye' WHEN outdated_logins <> '{}' THEN 'login' ELSE '' END) STORED;
GRANT UPDATE (outdated_logins, outdated_eyes) ON management_networks TO panoptes_app;

-- +goose Down
SET LOCAL lock_timeout = '3s';
ALTER TABLE management_networks DROP COLUMN outdated, DROP COLUMN outdated_eyes, DROP COLUMN outdated_logins;
ALTER TABLE infrastructure_snmp DROP COLUMN login_outdated;
ALTER TABLE worker_keys DROP COLUMN enrolled_again;
ALTER TABLE eye_keys DROP COLUMN enrolled_again;
