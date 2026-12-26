-- +goose Up
-- A login goes to new gear by itself once an administrator has set things up for that: gear in the network that's read with it, or the
-- network itself, with its login. Nobody has to press for it any more.
SET LOCAL lock_timeout = '3s';

ALTER TABLE management_networks
    -- It begins by itself, and goes on after a change. The others wait for a press, as ever.
    ADD COLUMN goes_on       boolean     NOT NULL DEFAULT false,
    -- It was made because of gear that was set up by hand there.
    ADD COLUMN by_itself     boolean     NOT NULL DEFAULT false,
    -- Somebody has said to leave it alone: nothing is looked for there, and what was only found there isn't read.
    ADD COLUMN left_alone_at timestamptz,
    -- Its community string goes to new gear by itself. v2c_sent_by_itself_since says whether that's so right now, and is empty while it's left
    -- alone and after a restore. What was chosen stays.
    ADD COLUMN sends_v2c     boolean     NOT NULL DEFAULT false;
GRANT UPDATE (goes_on, by_itself, left_alone_at, sends_v2c) ON management_networks TO panoptes_app;

UPDATE management_networks SET sends_v2c = true WHERE v2c_sent_by_itself_since IS NOT NULL;

-- Whoever has added one has said which login is for it. Only where somebody was told that a community string isn't sent to new gear, and
-- hasn't turned that on, it still waits.
UPDATE management_networks m SET goes_on = true, reads_since = coalesce(reads_since, now())
WHERE m.asks AND (v2c_sent_by_itself_since IS NOT NULL OR NOT EXISTS (SELECT 1 FROM management_network_logins l JOIN snmp_logins x USING (org_id, login_id)
    WHERE l.org_id = m.org_id AND l.management_network_id = m.management_network_id AND x.version = 'v2c'));

UPDATE management_networks SET reads_since = NULL, v2c_sent_by_itself_since = NULL WHERE NOT asks;

-- An administrator has set it up, and its network looks after it since.
ALTER TABLE infrastructure_devices ADD COLUMN was_by_hand boolean NOT NULL DEFAULT false,
    ADD COLUMN network_withdrawn boolean NOT NULL DEFAULT false;
GRANT UPDATE (was_by_hand, network_withdrawn) ON infrastructure_devices TO panoptes_app;

-- A completed handover or the original manual addition is evidence of who set it up.
-- Old tries and audit records can expire. Without evidence, do not extend a login to another device.
UPDATE infrastructure_devices d SET was_by_hand = true WHERE d.by_network AND (
    EXISTS (SELECT 1 FROM gear_tries t WHERE t.org_id = d.org_id AND t.hand_over = d.infrastructure_device_id AND t.state = 'done' AND t.looks_like = t.hand_over)
    OR EXISTS (SELECT 1 FROM audit_log a WHERE a.org_id = d.org_id AND a.object_kind = 'switch' AND a.object_id = d.infrastructure_device_id AND a.action = 'switch.added'));

-- The previous version must also withhold logins after a rollback. Keep the associations
-- outside the two tables it reads until an administrator explicitly resumes this network.
CREATE TABLE paused_network_logins (
    LIKE management_network_logins INCLUDING INDEXES,
    FOREIGN KEY (org_id, management_network_id) REFERENCES management_networks ON DELETE CASCADE,
    FOREIGN KEY (org_id, login_id) REFERENCES snmp_logins
);
CREATE TABLE paused_network_eyes (
    LIKE management_network_eyes INCLUDING INDEXES,
    FOREIGN KEY (org_id, management_network_id) REFERENCES management_networks ON DELETE CASCADE,
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);
GRANT SELECT, INSERT, DELETE ON paused_network_logins, paused_network_eyes TO panoptes_app;

-- +goose Down
-- With the older schema, leave stopped networks without permission to read.
UPDATE infrastructure_devices SET by_network = false, hand_over_at = NULL WHERE was_by_hand;
DROP TABLE paused_network_eyes, paused_network_logins;
ALTER TABLE infrastructure_devices DROP COLUMN was_by_hand, DROP COLUMN network_withdrawn;
ALTER TABLE management_networks DROP COLUMN goes_on, DROP COLUMN by_itself, DROP COLUMN left_alone_at, DROP COLUMN sends_v2c;
