package server

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// TellUnread is one look of a Finisher for devices that nobody reads.
func TellUnread(ctx context.Context, pool *pgxpool.Pool) error {
	return (&Finisher{Pool: pool}).tellUnread(ctx)
}

// AskAtOnce is one look of a Finisher for those that shouldn't wait for the daily run.
func AskAtOnce(ctx context.Context, configs Configs, pool *pgxpool.Pool) error {
	return (&Finisher{Configs: configs, Pool: pool}).askAtOnce(ctx)
}
