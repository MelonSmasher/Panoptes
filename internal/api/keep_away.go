package api

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/ingest/keepaway"
)

// noter writes down outside of the database what keeps eyes and workers away, right after somebody has changed that, so that a restore brings it
// back. The change stands whatever becomes of this: if it fails, ingest does it within minutes, and the doctor says so.
type noter struct {
	file keepaway.File
	pool *pgxpool.Pool
	log  *slog.Logger

	mu sync.Mutex
	// next is for each organization what's closed once it has been written down, by a pass that hasn't begun yet.
	next map[string]chan struct{}
	// since is when the pass has begun that's running.
	since map[string]time.Time
}

const (
	// noteFor is how long a change waits for that. Mostly, it takes some milliseconds.
	noteFor = 2 * time.Second
	// passFor is how long a pass may take. One that waits for a disk which doesn't answer can take longer all the same.
	passFor = 30 * time.Second
)

func newNoter(cfg Config) *noter {
	return &noter{file: keepaway.File{Dir: cfg.Deletions}, pool: cfg.Pool, log: cfg.Log, next: map[string]chan struct{}{}, since: map[string]time.Time{}}
}

// note has it written down, and waits a moment for that. Call it once the change is committed.
func (n *noter) note(ctx context.Context, org string) {
	if n.file.Dir == "" {
		return
	}
	done, stuck := n.ask(ctx, org)
	if stuck {
		return
	}
	select {
	case <-done:
	case <-time.After(noteFor):
	case <-ctx.Done():
	}
}

// ask returns what's closed once a pass is over that begins after this. stuck says that the one before it takes too long to wait for.
func (n *noter) ask(ctx context.Context, org string) (done chan struct{}, stuck bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if done = n.next[org]; done == nil {
		done = make(chan struct{})
		n.next[org] = done
	}
	since, running := n.since[org]
	if !running {
		n.since[org] = time.Now()
		go n.run(context.WithoutCancel(ctx), org)
	}
	return done, running && time.Since(since) > noteFor
}

// run makes passes until nobody asks for another one. There's only one at a time for each organization, however long the disk takes.
func (n *noter) run(ctx context.Context, org string) {
	for {
		n.mu.Lock()
		done := n.next[org]
		if done == nil {
			delete(n.since, org)
			n.mu.Unlock()
			return
		}
		delete(n.next, org)
		n.since[org] = time.Now()
		n.mu.Unlock()

		pass, cancel := context.WithTimeout(ctx, passFor)
		if err := n.file.Sync(pass, n.pool, org); err != nil {
			n.log.ErrorContext(ctx, "couldn't write down outside of the database what keeps eyes and workers away, so a restore right now would lose what's new", "error", err)
		}
		cancel()
		close(done)
	}
}
