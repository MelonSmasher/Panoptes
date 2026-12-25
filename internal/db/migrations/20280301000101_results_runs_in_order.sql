-- +goose Up

-- How often the bus had given the job to a worker when this run began. A later run has a higher number, whichever
-- worker did it and whatever its clock says. 0: the worker was too old to say so.
ALTER TABLE enrichment_runs ADD COLUMN delivery integer NOT NULL DEFAULT 0 CHECK (delivery >= 0);

-- +goose Down
ALTER TABLE enrichment_runs DROP COLUMN delivery;
