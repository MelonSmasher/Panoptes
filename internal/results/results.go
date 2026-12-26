// Package results decides when devices get looked at, and keeps what workers find out about
// them.
//
// Whoever wants a device to be looked at adds it to the schedule, with Ask. Ingest does so in the
// transaction that finds a new device or a changed address. A role of the panoptes binary issues
// the jobs from the schedule, a few at a time, so that none waits for long: what a job says about
// addresses and exclusions gets old.
//
// The same role applies the results. A worker is a program on another host that connects to
// anything at all, so nothing it says is taken for granted. A result counts only if it's from a
// worker that is assigned to the address space, answers a job that was really issued, and is
// about an address that still belongs to the binding that the job was for.
//
// # Reading services
//
// active_services has the open ports. They're a device's through its bindings: join on the
// organization, address space, address and generation. For a device that's stale, the closed
// binding that has its last known address will do, in the same way. The column service has the
// whole panoptes.enrich.v1.Service.
package results

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"golang.org/x/sync/errgroup"

	"github.com/melonsmasher/panoptes/internal/blob"
	"github.com/melonsmasher/panoptes/internal/classify/devices"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/outbox/aside"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// Config says how it works. Zero values mean the defaults.
type Config struct {
	// Every is how often a device is looked at, unless it has a setting of its own. Default 24 h.
	Every time.Duration
	// Never are addresses that no worker is to touch, on top of the exclusions: those of
	// Panoptes itself.
	Never []netip.Prefix
	// StartWithin is how long a job is good for before a worker starts it. Default 1 h.
	StartWithin time.Duration
	// Tick is how often to look for devices that are due. Default 2 s.
	Tick time.Duration
	// CertWarning is how long before a certificate expires there's an event about it. Default 14
	// days.
	CertWarning time.Duration
	// Blobs is where screenshots are kept, and Inbox where they arrive. Without both, there are none.
	Blobs, Inbox blob.Store
	// Pictures is how many screenshots there are of a device at most. Default 3.
	Pictures int
	// Screens says that people can allow pictures of VNC screens. Until they do, for each device, there are none.
	Screens bool
	// Cameras says the same for cameras.
	Cameras bool
	// HistoryKept is how long history stays. Default inventory.DefaultHistoryKept.
	HistoryKept time.Duration
	// Now is the clock. Default time.Now.
	Now func() time.Time
	// trusted is inventory.Trusted, unless a test says that its own time can be trusted.
	trusted func(context.Context, db.Querier, time.Time) (time.Time, error)
	// noDaily leaves the daily scans as they are though every port is to be tried. It's for tests of what else there is.
	noDaily bool
	// elapsed is a clock that nobody sets, and database the one of the database, if that isn't to be asked. They're for tests.
	elapsed  func() time.Duration
	database func() time.Time
	// retry is how long a message waits that couldn't be dealt with. Default 10 s.
	retry time.Duration
}

func (c Config) withDefaults() Config {
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&c.Every, usualEvery)
	def(&c.StartWithin, time.Hour)
	def(&c.Tick, 2*time.Second)
	def(&c.CertWarning, 14*24*time.Hour)
	def(&c.HistoryKept, inventory.DefaultHistoryKept)
	def(&c.retry, 10*time.Second)
	if c.Pictures <= 0 {
		c.Pictures = 3
	}
	if c.trusted == nil {
		c.trusted = inventory.Trusted
	}
	c.Pictures = min(c.Pictures, contract.MaxUploads)
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.elapsed == nil {
		began := time.Now()
		c.elapsed = func() time.Duration { return time.Since(began) }
	}
	return c
}

// Results issues jobs and applies what comes back. It also works out the types of devices.
type Results struct {
	pool  *pgxpool.Pool
	store *inventory.Store
	types *devices.Engine
	js    jetstream.JetStream
	aside *aside.Keeper
	cfg   Config
	log   *slog.Logger
	// waiting reports whether there are results on the bus that haven't been dealt with.
	waiting func(context.Context) (bool, error)
	unlucky unlucky
	// steady is about whether the clock is right again. Only clean uses it.
	steady steady
	// ended gets something when a job has ended.
	ended chan struct{}
}

// New returns one that works on this database and this message bus.
func New(pool *pgxpool.Pool, nc *nats.Conn, cfg Config, log *slog.Logger) (*Results, error) {
	r := &Results{pool: pool, store: inventory.New(pool, inventory.Config{}), types: devices.NewEngine(pool, log), aside: aside.New(pool, relay.StreamResults, log), cfg: cfg.withDefaults(), log: log, ended: make(chan struct{}, 1)}
	r.waiting = r.unread
	if nc != nil {
		var err error
		if r.js, err = jetstream.New(nc); err != nil {
			return nil, fmt.Errorf("results: %w", err)
		}
	}
	return r, nil
}

// Run works until ctx is cancelled.
func (r *Results) Run(ctx context.Context) error {
	group, ctx := errgroup.WithContext(ctx)
	group.Go(func() error { r.consume(ctx); return nil })
	group.Go(func() error { r.tick(ctx); return nil })
	group.Go(func() error { r.types.Run(ctx); return nil })
	return group.Wait()
}

// Ask has a device looked at soon, in one address space. It's part of the caller's transaction. If a
// worker is at it, there's another look after that one, as with Request.
//
// It isn't due at once: a device that turns up mostly gets an IPv6 address within a few seconds of its IPv4 one, and
// one look is for both. What somebody has asked for already isn't put off for that, and stays what a person wants.
func Ask(ctx context.Context, tx pgx.Tx, org identity.OrgID, device identity.DeviceID, space identity.SpaceID, reason identity.EnrichReason) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO enrichment_schedule AS s (org_id, device_id, address_space_id, due_at, reason, asked_at)
		VALUES ($1, $2, $3, clock_timestamp() + $5::interval, $4, clock_timestamp())
		ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE
			SET due_at = CASE WHEN `+issued+` THEN s.due_at ELSE least(s.due_at, EXCLUDED.due_at) END,
				reason = CASE WHEN s.asked_at > coalesce(s.issued_at, '-infinity') AND (s.reason = 'requested' OR s.reason = 'new_device' AND EXCLUDED.reason <> 'requested') THEN s.reason ELSE EXCLUDED.reason END,
				asked_at = `+askedNow("EXCLUDED.asked_at"),
		org, device, space, jobReason(reason), together)
	if err != nil {
		return fmt.Errorf("results: asking for a look at device %s: %w", device, err)
	}
	return nil
}

func jobReason(r identity.EnrichReason) string {
	switch r {
	case identity.EnrichNewDevice:
		return "new_device"
	case identity.EnrichIPv4Changed, identity.EnrichMACChanged:
		return "address_changed"
	}
	return "requested"
}
