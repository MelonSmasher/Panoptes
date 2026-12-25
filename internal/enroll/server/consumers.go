package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/natsauth"
)

// Consumers makes sure that every enrolled eye has the consumer that it reads its config
// through. The bucket is the relay's to create, and until it has, this waits.
type Consumers struct {
	JS   jetstream.JetStream
	Pool *pgxpool.Pool
	Log  *slog.Logger
	// Every is how often to check them all, in case NATS has lost some. Default 5 minutes.
	Every time.Duration
}

const (
	consumerTimeout = 3 * time.Second
	// consumerRetry is how soon to try again if NATS or the bucket isn't there yet.
	consumerRetry = 5 * time.Second
)

// Ensure creates the consumer of one eye, or brings it up to date.
func (c *Consumers) Ensure(ctx context.Context, orgID, eyeID string) error {
	ctx, cancel := context.WithTimeout(ctx, consumerTimeout)
	defer cancel()
	if _, err := c.JS.CreateOrUpdateConsumer(ctx, natsauth.EyeConfigStream, enroll.ConfigConsumer(orgID, eyeID)); err != nil {
		return fmt.Errorf("enroll: the config consumer of eye %s: %w", eyeID, err)
	}
	return nil
}

// Enrolled is for Config.Enrolled. If it fails, Run makes up for it.
func (c *Consumers) Enrolled(ctx context.Context, orgID, eyeID string) {
	if err := c.Ensure(ctx, orgID, eyeID); err != nil {
		c.Log.WarnContext(ctx, "an eye can't read its config yet; trying again later", "eye", eyeID, "error", err)
	}
}

// Run looks after the consumers of all eyes until ctx is cancelled.
func (c *Consumers) Run(ctx context.Context) error {
	every := c.Every
	if every <= 0 {
		every = 5 * time.Minute
	}
	last := ""
	for ctx.Err() == nil {
		wait := every
		if err := c.ensureAll(ctx); err != nil && ctx.Err() == nil {
			wait = min(consumerRetry, every)
			if err.Error() != last {
				c.Log.WarnContext(ctx, "eyes may not be able to read their configs; still trying", "error", err)
			}
			last = err.Error()
		} else {
			last = ""
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
	return nil
}

func (c *Consumers) ensureAll(ctx context.Context) error {
	type eye struct{ OrgID, EyeID string }
	rows, err := c.Pool.Query(ctx, `SELECT org_id, eye_id FROM eye_keys WHERE revoked_at IS NULL ORDER BY org_id, eye_id`)
	if err != nil {
		return fmt.Errorf("enroll: listing the eyes: %w", err)
	}
	eyes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[eye])
	if err != nil {
		return fmt.Errorf("enroll: listing the eyes: %w", err)
	}
	for _, e := range eyes {
		err := c.Ensure(ctx, e.OrgID, e.EyeID)
		if errors.Is(err, jetstream.ErrStreamNotFound) || errors.Is(err, context.DeadlineExceeded) || !c.JS.Conn().IsConnected() {
			return err // it would be the same for the rest
		}
		if err != nil {
			c.Log.ErrorContext(ctx, "an eye can't read its config", "eye", e.EyeID, "error", err)
		}
	}
	return nil
}
