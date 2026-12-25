package server

import (
	"context"
	"fmt"
	"time"

	"github.com/melonsmasher/panoptes/internal/db"
)

// endEvery is how often to look for transactions of the enrollment login that take too long.
const endEvery = 5 * time.Second

// endLongEnrollments ends transactions of the login that eyes and workers enroll with, if they take
// longer than anything it's for. The login has timeouts, but whoever has taken over that process can
// turn them off, hold a lock, and have everybody wait who changes settings.
//
// It runs until ctx is cancelled.
func (f *Finisher) endLongEnrollments(ctx context.Context) {
	last := ""
	for ctx.Err() == nil {
		err := f.watchLong(ctx)
		if ctx.Err() != nil {
			return
		}
		if text := err.Error(); text != last {
			f.Log.WarnContext(ctx, "nobody ends what the enrollment login does for too long; still trying", "error", err)
			last = text
		}
		select {
		case <-ctx.Done():
		case <-time.After(finishRetry):
		}
	}
}

func (f *Finisher) watchLong(ctx context.Context) error {
	conn, err := db.Own(ctx, f.Pool) // all of the pool's could be waiting for that very lock
	if err != nil {
		return fmt.Errorf("enroll: connecting: %w", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	tick := time.NewTicker(endEvery)
	defer tick.Stop()
	for {
		var ended int
		if err := conn.QueryRow(ctx, `SELECT end_long_enrollments()`).Scan(&ended); err != nil {
			return fmt.Errorf("enroll: ending long transactions of the enrollment login: %w", err)
		}
		if ended > 0 {
			f.Log.WarnContext(ctx, "ended transactions of the enrollment login that took far too long. Is that process still what it should be?", "count", ended)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}
