-- +goose Up

-- Whether the eyes of a management network ask there who answers over SNMPv3. Whoever has named one before they did was
-- told that nothing is sent, so those stay silent until somebody says otherwise, with the password. A program from
-- before this adds them silently too.
ALTER TABLE management_networks ADD COLUMN asks boolean NOT NULL DEFAULT false;
GRANT UPDATE (asks) ON management_networks TO panoptes_app;

-- +goose Down
ALTER TABLE management_networks DROP COLUMN asks;
