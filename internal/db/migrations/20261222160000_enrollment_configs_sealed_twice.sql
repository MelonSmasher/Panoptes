-- +goose Up

-- Configs used to be sealed in a way that the api's own key opens. The role enrollment has that
-- key, and the SNMP credentials of switches are in there. No eye takes such a config any more, so
-- none is kept: every eye that's enrolled gets another one from the api, as if its newest one
-- lacked something. The versions stay, because the next one has to be higher, and because
-- snapshots refer to them.
UPDATE eyes e SET config_incomplete_since = now()
    WHERE config_incomplete_since IS NULL
        AND EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id = e.org_id AND k.eye_id = e.eye_id AND k.revoked_at IS NULL)
        AND EXISTS (SELECT 1 FROM eye_configs c WHERE c.org_id = e.org_id AND c.eye_id = e.eye_id);
UPDATE eye_configs SET payload = '';
DELETE FROM outbox WHERE subject LIKE '$KV.eye-config.%';

-- +goose Down
-- They can't be brought back.
SELECT 1;
