-- +goose Up
SET LOCAL lock_timeout = '3s';
-- Who has decided at which sites a worker scans. open: nobody yet, because it's new. Then Panoptes does, if the worker only gets into networks at
-- one site. itself: that's what has happened. people: somebody has, or it's from before, and then it's theirs to change.
ALTER TABLE workers ADD COLUMN site_choice text NOT NULL DEFAULT 'people' CHECK (site_choice IN ('open', 'itself', 'people'));
GRANT UPDATE (site_choice) ON workers TO panoptes_app;

-- +goose Down
SET LOCAL lock_timeout = '3s';
ALTER TABLE workers DROP COLUMN site_choice;
