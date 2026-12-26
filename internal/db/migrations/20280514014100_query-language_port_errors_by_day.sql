-- The page of all ports asks which ones had errors since yesterday whenever somebody opens it, and only a few have any.
-- +goose Up
SET LOCAL lock_timeout = '3s';
CREATE INDEX port_errors_by_day ON port_errors (org_id, day);

-- +goose Down
SET LOCAL lock_timeout = '3s';
DROP INDEX port_errors_by_day;
