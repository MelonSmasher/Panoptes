// Package indexer keeps the search index in step with Postgres. The index has one document
// for each device, and holds nothing that can't be made again.
//
// An index trigger says that a device has changed. The indexer reads the device as it is by
// then, makes its document, and writes that with the device's version, so that whichever
// write is late can't undo a newer one. A device that was merged away or retired is deleted,
// also with its version, and the index remembers that for a while.
//
// # Names
//
// Searches use the alias "hosts". It points to one of the indices "hosts-v1", "hosts-v2" and
// so on. Writes go to every index that has the alias "hosts-write". That's looked up again
// for each batch of triggers, after they've arrived.
//
// # Rebuilding
//
// A new mapping or projection needs a new index. It gets the write alias when it's created,
// before the first device is read for it. So a change either comes early enough to be read,
// or its trigger comes late enough to be written to the new index as well. Once every device
// has been copied, "hosts" moves over in one step.
//
// That leaves deletes. A device can be deleted between being read and being copied. Then the
// new index remembers the delete, and refuses the older copy. But it forgets if OpenSearch
// restarts. So after the move, everything in the new index is checked against Postgres.
//
// One process builds at a time, holding an advisory lock in Postgres. If it dies, the next
// one starts from scratch.
package indexer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"golang.org/x/sync/errgroup"

	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/outbox/aside"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// Alias is where searches find the current index.
const Alias = "hosts"

// Config tunes an indexer. Zero fields get defaults.
type Config struct {
	// Alias is the name to search under, and the start of every index's name. Tests that
	// share a server each have their own. Default Alias.
	Alias string
	// Shards is how many parts the index is split into. Default 1, which is enough for
	// hundreds of thousands of devices. Changing it rebuilds the index.
	Shards int
	// Rebuild can be any text. Changing it rebuilds the index once. That's needed after
	// Postgres was restored from a backup, because devices are then back at versions that the
	// index has seen already.
	Rebuild string

	// Batch is the most triggers handled together. Default 200.
	Batch int
	// Page is how many devices a rebuild reads at a time. Default 500.
	Page int
	// Timeout is how long a batch may take before it's given up and tried again. It has to be
	// well below the consumer's AckWait, and below Grace. Default 1 minute.
	Timeout time.Duration
	// RetryMin and RetryMax bound the wait after a failure. Defaults 1 s and 30 s.
	RetryMin, RetryMax time.Duration
	// Check is how often to make sure that there's an index, and to look for old ones to
	// remove. Default 1 minute.
	Check time.Duration
	// Grace is how long to keep an index that nothing uses any more. A batch that started
	// earlier may still write to it, and would bring it back if it were gone. Default 10
	// minutes.
	Grace time.Duration
	// Settle is how long a change may take to get to the index. What differs from the database is looked at again after it.
	// Default 5 minutes.
	Settle time.Duration
	// Pause is how long to leave the others alone between two pages of a comparison. Default 200 ms.
	Pause time.Duration
}

func (c Config) withDefaults() Config {
	number := func(n *int, def int) {
		if *n <= 0 {
			*n = def
		}
	}
	duration := func(d *time.Duration, def time.Duration) {
		if *d <= 0 {
			*d = def
		}
	}
	if c.Alias == "" {
		c.Alias = Alias
	}
	number(&c.Shards, 1)
	number(&c.Batch, 200)
	number(&c.Page, 500)
	duration(&c.Timeout, time.Minute)
	duration(&c.RetryMin, time.Second)
	duration(&c.RetryMax, 30*time.Second)
	duration(&c.Check, time.Minute)
	duration(&c.Grace, 10*time.Minute)
	duration(&c.Settle, 5*time.Minute)
	duration(&c.Pause, 200*time.Millisecond)
	return c
}

// How long an index remembers what was deleted. Until then, it refuses an older version of
// the document. The longer time is for an index that's being built.
const (
	keepDeletes         = "1h"
	keepDeletesBuilding = "30d"
)

// Indexer keeps the search index up to date.
type Indexer struct {
	src  Source
	pool *pgxpool.Pool // for the lock
	os   *opensearch.Client
	js   jetstream.JetStream
	// aside is for the triggers that keep bringing down this program.
	aside *aside.Keeper
	cfg   Config
	log   *slog.Logger

	triggers *wire.Consumer
	// format identifies the mapping and the projection that this program needs.
	format string
	// names matches the indices this program looks after.
	names *regexp.Regexp

	missing chan struct{}        // has something in it when there was no index to write to
	unused  map[string]time.Time // when an index was first seen not to be in use

	// step is for tests. It's called at points where something else could happen.
	step func(string)
}

// New returns an indexer that reads devices from src. pool is a connection to the database
// that all indexers of the installation share.
func New(src Source, pool *pgxpool.Pool, client *opensearch.Client, nc *nats.Conn, cfg Config, log *slog.Logger) (*Indexer, error) {
	cfg = cfg.withDefaults()
	js, err := jetstream.New(nc)
	if err != nil {
		return nil, fmt.Errorf("indexer: %w", err)
	}
	triggers, err := wire.NewConsumer(wire.IndexTriggers, "", log)
	if err != nil {
		return nil, fmt.Errorf("indexer: %w", err)
	}
	x := &Indexer{
		src: src, pool: pool, os: client, js: js, aside: aside.New(pool, relay.StreamIndex, log), cfg: cfg, log: log, triggers: triggers,
		names:   regexp.MustCompile(`^` + regexp.QuoteMeta(cfg.Alias) + `-v([1-9][0-9]{0,8})$`),
		missing: make(chan struct{}, 1), unused: map[string]time.Time{}, step: func(string) {},
	}
	sum := sha256.Sum256(fmt.Appendf(hostindex.JSON(x.body()), "projection %d rebuild %q", projection, cfg.Rebuild))
	x.format = hex.EncodeToString(sum[:8])
	return x, nil
}

// Run keeps the index up to date until ctx is cancelled, and then returns nil. It rides out
// failures of Postgres, NATS and OpenSearch: triggers wait in NATS until they're done. Call
// it once.
func (x *Indexer) Run(ctx context.Context) error {
	var g errgroup.Group
	g.Go(func() error { x.maintain(ctx); return nil })
	g.Go(func() error { x.consume(ctx); return nil })
	g.Go(func() error { x.guard(ctx); return nil })
	return g.Wait()
}

// body is what a new index is created with, apart from its aliases and its format.
func (x *Indexer) body() hostindex.Object {
	body := hostindex.Index(query.Default(), Phase)
	settings := body["settings"].(hostindex.Object)
	settings["index.number_of_shards"] = x.cfg.Shards
	// A copy on another node, if there is one.
	settings["index.auto_expand_replicas"] = "0-1"
	settings["index.gc_deletes"] = keepDeletesBuilding
	return body
}

func (x *Indexer) writeAlias() string { return x.cfg.Alias + "-write" }

// number returns the number in an index's name, or 0 if the index isn't one of ours.
func (x *Indexer) number(name string) int {
	m := x.names.FindStringSubmatch(name)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1]) // it has few enough digits
	return n
}

// wait waits, or returns early if ctx is cancelled or wake has something in it.
func wait(ctx context.Context, d time.Duration, wake <-chan struct{}) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	case <-wake:
	}
}

// backoff is how long to wait after the nth failure in a row. It doubles each time.
func (x *Indexer) backoff(n int) time.Duration {
	d := x.cfg.RetryMin
	for ; n > 1 && d < x.cfg.RetryMax; n-- {
		d *= 2
	}
	return min(d, x.cfg.RetryMax)
}
