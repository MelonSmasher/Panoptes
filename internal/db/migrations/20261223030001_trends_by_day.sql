-- +goose Up

-- For removing old numbers, and for comparing two days of all searches. The primary key begins with the
-- search.
CREATE INDEX trend_search_counts_day ON trend_search_counts (org_id, day);

-- +goose Down
DROP INDEX trend_search_counts_day;
