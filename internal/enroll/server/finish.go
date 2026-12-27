package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db"
)

const (
	// incompleteChannel is where Postgres says that somebody has written an incomplete config.
	incompleteChannel = "eye_config_incomplete"

	// finishEvery is how often to look for incomplete configs without being told.
	finishEvery = time.Minute
	// finishRetry is how soon to try again after something went wrong.
	finishRetry = 5 * time.Second
)

// markIncomplete notes whether an eye's newest config lacks credentials, in the transaction that
// writes it. If it does, whoever listens hears of it once that's committed. When clearEnrollment is
// false, an eye whose config_incomplete_since still marks its enrollment (equal to enrolledAt)
// stays marked so Finisher still creates its NATS config consumer.
func markIncomplete(ctx context.Context, tx pgx.Tx, orgID, eyeID string, incomplete bool, enrolledAt time.Time, clearEnrollment bool) error {
	var err error
	switch {
	case incomplete:
		if enrolledAt.IsZero() {
			_, err = tx.Exec(ctx, `UPDATE eyes SET config_incomplete_since = now() WHERE org_id = $1 AND eye_id = $2 AND config_incomplete_since IS NULL`, orgID, eyeID)
		} else {
			_, err = tx.Exec(ctx, `UPDATE eyes SET config_incomplete_since = greatest(now(), $3::timestamptz + interval '1 microsecond') WHERE org_id = $1 AND eye_id = $2 AND config_incomplete_since IS NULL`, orgID, eyeID, enrolledAt)
		}
	case clearEnrollment || enrolledAt.IsZero():
		_, err = tx.Exec(ctx, `UPDATE eyes SET config_incomplete_since = NULL WHERE org_id = $1 AND eye_id = $2 AND config_incomplete_since IS NOT NULL`, orgID, eyeID)
	default:
		_, err = tx.Exec(ctx, `UPDATE eyes SET config_incomplete_since = NULL WHERE org_id = $1 AND eye_id = $2 AND config_incomplete_since IS NOT NULL AND config_incomplete_since IS DISTINCT FROM $3`, orgID, eyeID, enrolledAt)
	}
	if err != nil {
		return fmt.Errorf("enroll: noting whether the config of eye %s is complete: %w", eyeID, err)
	}
	if !incomplete {
		return nil
	}
	if _, err := tx.Exec(ctx, `SELECT pg_notify($1, '')`, incompleteChannel); err != nil {
		return fmt.Errorf("enroll: telling the api about an incomplete config: %w", err)
	}
	return nil
}

// needsConfig is whether somebody has to write a config for the eye e: it has just enrolled, its
// newest one lacks credentials, or it has a key that no administrator has let in and that nobody
// has been told about.
const needsConfig = `(e.config_incomplete_since IS NOT NULL OR EXISTS (
	SELECT 1 FROM eye_keys k WHERE k.org_id = e.org_id AND k.eye_id = e.eye_id AND k.revoked_at IS NULL AND k.approved IS NULL AND NOT ` + approvedKey + `))`

// Finisher writes the first config of every eye that enrolls. The endpoint for that can't: it has no
// keys. It also writes one for every eye whose newest lacks credentials, because whoever wrote it
// had no key for them. The marks are in the database, so nothing is lost while no Finisher runs.
// Several can run at the same time.
//
// A login can stop to be fit for a device, and be so again, without anybody changing a setting: see lookAgain. If that
// lasts, people are told: see tellUnread. And eyes are to ask some addresses at once who's there: see askAtOnce. Once
// it has started, it tells eyes again whose logins are being changed: see changesAgain.
//
// It also keeps the endpoint from holding up everybody else, and has people told about who's shut out:
// see endLongEnrollments and tellSuspended. And it has them told if nobody guards the bus or a worker's host: see
// tellUnguarded and tellUnguardedWorkers.
type Finisher struct {
	// Configs need Secrets.
	Configs Configs
	Pool    *pgxpool.Pool
	Log     *slog.Logger
	// Consumers makes sure that the eye can read what it's sent. Without it, somebody else has to.
	Consumers *Consumers
	// Every is how often to look without being told. Default a minute.
	Every time.Duration

	// again are the eyes that changesAgain still has to write a config for. Nil until it has looked.
	again []changingEye
}

// Run works until ctx is cancelled.
func (f *Finisher) Run(ctx context.Context) {
	var others sync.WaitGroup
	defer others.Wait()
	others.Go(func() { f.endLongEnrollments(ctx) })
	last := ""
	for ctx.Err() == nil {
		err := f.watch(ctx)
		if ctx.Err() != nil {
			return
		}
		if text := err.Error(); text != last {
			f.Log.WarnContext(ctx, "eyes may have to wait for their configs; still trying", "error", err)
			last = text
		}
		select {
		case <-ctx.Done():
		case <-time.After(finishRetry):
		}
	}
}

// watch finishes configs as they come, until something goes wrong.
func (f *Finisher) watch(ctx context.Context) error {
	conn, err := db.Own(ctx, f.Pool) // it listens, so the pool can't have it back
	if err != nil {
		return fmt.Errorf("enroll: connecting: %w", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	if _, err := conn.Exec(ctx, "LISTEN "+incompleteChannel); err != nil {
		return fmt.Errorf("enroll: listening for incomplete configs: %w", err)
	}
	every := f.Every
	if every <= 0 {
		every = finishEvery
	}
	for {
		// What was marked before anyone listened is here too.
		if err := errors.Join(f.tellSuspended(ctx), f.tellUnguarded(ctx), f.tellUnguardedWorkers(ctx), f.Finish(ctx), f.changesAgain(ctx), f.lookAgain(ctx), f.makersAgain(ctx), f.networksAgain(ctx), f.askAtOnce(ctx), f.tellNetworkChange(ctx), f.tellUnread(ctx), f.tellSingleUnread(ctx)); err != nil {
			return err
		}
		wait, cancel := context.WithTimeout(ctx, every)
		_, err := conn.WaitForNotification(wait)
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil && !pgconn.Timeout(err) {
			return fmt.Errorf("enroll: listening for incomplete configs: %w", err)
		}
	}
}

// Finish writes a config for every eye that needs one.
func (f *Finisher) Finish(ctx context.Context) error {
	if err := f.revokeEarlyTokens(ctx); err != nil {
		return err
	}
	type eye struct {
		OrgID, EyeID string
		// Polls is whether it takes the key for credentials.
		Polls bool
		// Has is whether there's a config for the key that it has now.
		Has bool
	}
	rows, err := f.Pool.Query(ctx, `
		SELECT org_id, eye_id, EXISTS (SELECT 1 FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
				WHERE d.org_id = e.org_id AND d.poller_eye_id = e.eye_id)
			OR EXISTS (SELECT 1 FROM single_approvals sa WHERE sa.org_id = e.org_id AND sa.eye_id = e.eye_id AND NOT sa.auth_failed),
			EXISTS (SELECT 1 FROM eye_configs c JOIN eye_keys k ON k.org_id = c.org_id AND k.eye_id = c.eye_id AND k.revoked_at IS NULL
				WHERE c.org_id = e.org_id AND c.eye_id = e.eye_id AND c.created_at >= k.enrolled_at AND c.payload <> '')
		FROM eyes e WHERE `+needsConfig+` ORDER BY config_incomplete_since`)
	if err != nil {
		return fmt.Errorf("enroll: looking for incomplete configs: %w", err)
	}
	eyes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[eye])
	if err != nil {
		return fmt.Errorf("enroll: looking for incomplete configs: %w", err)
	}
	noKey := NewDeviceSecrets(f.Configs.Secrets).Usable()
	var problems []error
	for _, e := range eyes {
		if e.Polls && e.Has && noKey != nil {
			// It would only write more of the same.
			problems = append(problems, fmt.Errorf("enroll: the credentials for eye %s: %w", e.EyeID, noKey))
			continue
		}
		version, err := f.finish(ctx, e.OrgID, e.EyeID)
		switch {
		case err != nil:
			problems = append(problems, err) // the others can still have theirs
		case version > 0:
			if f.Consumers != nil {
				f.Consumers.Enrolled(ctx, e.OrgID, e.EyeID) // it says if it can't
			}
			f.Log.InfoContext(ctx, "sent an eye a config", "eye", e.EyeID, "version", version)
		}
	}
	return errors.Join(append(problems, f.noteScopes(ctx))...)
}

func (f *Finisher) finish(ctx context.Context, orgID, eyeID string) (version uint64, err error) {
	err = pgx.BeginFunc(ctx, f.Pool, func(tx pgx.Tx) error {
		// An eye that enrolls again meanwhile has to wait, or has just got another key. Either way,
		// what this reads after the lock goes together.
		if err := LockSettings(ctx, tx, orgID); err != nil {
			return err
		}
		var still bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM eyes e WHERE org_id = $1 AND eye_id = $2 AND `+needsConfig+`)`,
			orgID, eyeID).Scan(&still); err != nil {
			return fmt.Errorf("enroll: looking at eye %s: %w", eyeID, err)
		}
		if !still {
			return nil // somebody else was faster
		}
		version, err = f.Configs.write(ctx, tx, orgID, eyeID, 0, true)
		if errors.Is(err, ErrNotEnrolled) {
			// It was shut out before anyone got to it. It gets a config when it enrolls again.
			version = 0
			return markIncomplete(ctx, tx, orgID, eyeID, false, time.Time{}, true)
		}
		return err
	})
	return version, err
}
