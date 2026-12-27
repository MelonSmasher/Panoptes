package server

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// LookOnce is what Run does every minute for the configs: it writes those that are missing, and those with a login that may not be used
// any more, or that may be used again, and those with new network evidence. It's for tests of other packages.
func (f *Finisher) LookOnce(ctx context.Context) error {
	return errors.Join(f.Finish(ctx), f.lookAgain(ctx), f.networksAgain(ctx))
}

// AskOnce is what Run does for those that eyes ask at once, at a time that somebody else's clock says. It's for tests of other packages.
func (f *Finisher) AskOnce(ctx context.Context, org string, at time.Time) error {
	return pgx.BeginFunc(ctx, f.Pool, func(tx pgx.Tx) error { return f.Configs.AskAtOnce(ctx, tx, org, at) })
}
