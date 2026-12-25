package server

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// TellUnread is one look of a Finisher for devices that nobody reads.
func TellUnread(ctx context.Context, pool *pgxpool.Pool) error {
	return (&Finisher{Pool: pool}).tellUnread(ctx)
}
