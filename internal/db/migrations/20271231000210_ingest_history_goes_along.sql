-- +goose Up

-- When users split a device, or undo a merge, the history of the part that leaves goes along with it.
GRANT UPDATE (device_id) ON binding_history, device_name_history, passive_service_history, active_service_history TO panoptes_app;

-- +goose Down
REVOKE UPDATE (device_id) ON binding_history, device_name_history, passive_service_history, active_service_history FROM panoptes_app;
