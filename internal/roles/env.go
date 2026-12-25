package roles

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"

	"github.com/melonsmasher/panoptes/internal/db"
)

// Env is what a role is set up with.
type Env struct {
	// Settings is the configuration. Setup needn't check Settings.Err: that's done after it.
	Settings *Settings
	// Log is the role's own logger.
	Log *slog.Logger

	shared *shared
	health *health
}

// DB returns the process's database pool, connected with the application's privileges. No
// role runs until the database is reachable and its schema is recent enough.
//
// It reads DB_URL and DB_MAX_CONNS.
func (e *Env) DB() (*pgxpool.Pool, error) { return e.shared.db() }

// NATS returns the process's NATS connection. It may not be connected yet, and it
// reconnects for as long as the process runs. While it's down, publishing fails right away
// instead of filling a buffer, so whatever must not be lost belongs in the outbox.
//
// It reads NATS_URL, NATS_CREDS (a credentials file's contents) and NATS_CA (the PEM
// certificate of the authority that signed the server's).
func (e *Env) NATS() (*nats.Conn, error) { return e.shared.nats() }

// Ready adds a check to the readiness endpoint. The process counts as ready while every
// check returns nil. DB and NATS come with one each.
func (e *Env) Ready(name string, check func(context.Context) error) { e.health.add(name, check) }

// shared holds the connections that the roles of one process have in common.
type shared struct {
	settings *Settings
	log      *slog.Logger
	health   *health

	mu   sync.Mutex
	pool *pgxpool.Pool
	nc   *nats.Conn
}

func (s *shared) db() (*pgxpool.Pool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pool != nil {
		return s.pool, nil
	}
	url, maxConns := s.settings.Required("DB_URL"), s.settings.Int("DB_MAX_CONNS", 0)
	if maxConns > math.MaxInt32 {
		return nil, errors.New(EnvPrefix + "DB_MAX_CONNS is too large")
	}
	if url == "" {
		return nil, errMissing
	}
	//nolint:gosec // checked above
	pool, err := db.Open(context.Background(), db.Config{URL: url, MaxConns: int32(maxConns), AppName: "panoptes"})
	if err != nil {
		return nil, err
	}
	s.pool = pool
	s.health.add("database", func(ctx context.Context) error { return db.Check(ctx, pool) })
	return pool, nil
}

func (s *shared) nats() (*nats.Conn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nc != nil {
		return s.nc, nil
	}
	url, creds, ca := s.settings.Required("NATS_URL"), s.settings.Source("NATS_CREDS"), s.settings.String("NATS_CA", "")
	if url == "" {
		return nil, errMissing
	}
	nc, err := connectNATS(url, creds, ca, s.log)
	if err != nil {
		return nil, err
	}
	s.nc = nc
	s.health.add("nats", func(context.Context) error {
		if nc.IsConnected() {
			return nil
		}
		if err := nc.LastError(); err != nil {
			return fmt.Errorf("not connected: %w", err)
		}
		return errors.New("not connected")
	})
	return nc, nil
}

// errMissing stands for a problem that Settings has already recorded.
var errMissing = errors.New("a required setting is missing")

// waitForDB returns once the database is usable, if any role uses it. It gives up only
// when ctx is cancelled, or on a problem that waiting can't solve.
func (s *shared) waitForDB(ctx context.Context) error {
	if s.pool == nil {
		return nil
	}
	last := ""
	for {
		err := s.checkDB(ctx)
		if err == nil || errors.Is(err, db.ErrPrivileged) || ctx.Err() != nil {
			return err
		}
		if msg := err.Error(); msg != last {
			s.log.WarnContext(ctx, "waiting for the database", "error", err)
			last = msg
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

func (s *shared) checkDB(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return db.Check(ctx, s.pool)
}

// closeTimeout is how long closing the connections may take. Docker kills a container 10 seconds after
// asking it to stop, of which the roles have had 8. But if a role has failed, nobody kills anything.
const closeTimeout = 1500 * time.Millisecond

// close closes the connections. The roles are done with them. If one of them has left something behind
// that still holds a connection, that could take for ever. Then the process ends without it, and whatever
// supervises it starts it again.
func (s *shared) close() {
	done := make(chan struct{})
	go func() { defer close(done); s.closeAll() }()
	select {
	case <-done:
	case <-time.After(closeTimeout):
		s.log.Warn("something still uses the connections; leaving without closing them")
	}
}

func (s *shared) closeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nc != nil {
		if s.nc.IsConnected() {
			_ = s.nc.FlushTimeout(time.Second) // the last acknowledgements, best effort
		}
		s.nc.Close()
	}
	if s.pool != nil {
		s.pool.Close()
	}
}
