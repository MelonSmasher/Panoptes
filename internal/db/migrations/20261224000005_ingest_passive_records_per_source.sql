-- +goose Up

-- Remember which host announced each passive record, so one noisy device can't crowd out what
-- others say: the record cap is counted first per source, then per interface.
ALTER TABLE passive_records ADD COLUMN src_mac macaddr;
CREATE INDEX passive_records_source ON passive_records (org_id, eye_id, interface, src_mac);

-- +goose Down
DROP INDEX passive_records_source;
ALTER TABLE passive_records DROP COLUMN src_mac;
