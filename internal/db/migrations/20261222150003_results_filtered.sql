-- +goose Up

-- A port that a firewall starts to drop never says that it's closed. If it stays silent at several
-- complete looks in a row, while its host answers on others, it counts as filtered.
ALTER TABLE active_services
    ADD COLUMN silent_looks integer NOT NULL DEFAULT 0,
    -- The job that found it silent last, until that job is complete.
    ADD COLUMN silent_job   text;
ALTER TABLE active_service_history DROP CONSTRAINT active_service_history_end_reason_check,
    ADD CONSTRAINT active_service_history_end_reason_check CHECK (end_reason IN ('closed', 'filtered', 'changed', 'moved'));

-- +goose Down
ALTER TABLE active_service_history DROP CONSTRAINT active_service_history_end_reason_check,
    ADD CONSTRAINT active_service_history_end_reason_check CHECK (end_reason IN ('closed', 'changed', 'moved'));
ALTER TABLE active_services DROP COLUMN silent_job, DROP COLUMN silent_looks;
