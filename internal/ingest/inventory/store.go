package inventory

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

// ErrConflict means that something changed since it was read. Update tries again by itself.
var ErrConflict = errors.New("inventory: changed by someone else meanwhile")

// Config says how a Store works. The zero value will do.
type Config struct {
	// Vendor returns who a MAC's block is registered to, or "". Nil: nobody knows.
	Vendor func(identity.MAC) string
	// Enrich asks for a look at a device that's new or has another address, in the transaction
	// that finds that out. The device is written by then. Nil: nobody looks at devices.
	Enrich func(context.Context, pgx.Tx, identity.OrgID, identity.EnrichRequest) error
}

// Store changes the inventory.
type Store struct {
	pool *pgxpool.Pool
	cfg  Config
}

// New returns a store. Its pool has the application's privileges.
func New(pool *pgxpool.Pool, cfg Config) *Store { return &Store{pool: pool, cfg: cfg} }

// attempts is how often Update tries a transaction that others keep getting in the way of.
const attempts = 10

// Update runs fn in a transaction for one organization, and commits what it wrote, together
// with its events and index triggers. If someone else changed the same devices or addresses
// meanwhile, fn runs again in a new transaction, so it has to start from nothing each time.
func (s *Store) Update(ctx context.Context, org identity.OrgID, fn func(ctx context.Context, tx *Tx) error) error {
	return s.update(ctx, org, fn, nil)
}

// Try is Update, but in the end nothing has changed. It's how to find out whether fn would work.
func (s *Store) Try(ctx context.Context, org identity.OrgID, fn func(ctx context.Context, tx *Tx) error) error {
	worked := errors.New("inventory: it was only a try")
	if err := s.update(ctx, org, fn, worked); !errors.Is(err, worked) {
		return err
	}
	return nil
}

// update commits what fn did, or ends with an error in place of that.
func (s *Store) update(ctx context.Context, org identity.OrgID, fn func(ctx context.Context, tx *Tx) error, instead error) error {
	for n := 1; ; n++ {
		err := pgx.BeginFunc(ctx, s.pool, func(ptx pgx.Tx) error {
			if err := LockPictures(ctx, ptx, org); err != nil {
				return err
			}
			tx := &Tx{Tx: ptx, org: org, cfg: s.cfg, claims: map[identity.AddrKey]time.Time{}, reindexed: map[string]bool{}, touched: map[string]bool{}}
			if err := fn(ctx, tx); err != nil {
				return err
			}
			if err := tx.finish(ctx); err != nil {
				return err
			}
			return instead
		})
		if err == nil || !retry(err) || n == attempts {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(rand.N(time.Duration(n) * 10 * time.Millisecond)): //nolint:gosec // only spreads them out
		}
	}
}

// retry reports whether a transaction failed only because of another one.
func retry(err error) bool {
	if errors.Is(err, ErrConflict) || errors.Is(err, identity.ErrBindingsChanged) {
		return true
	}
	var pe *pgconn.PgError
	if !errors.As(err, &pe) {
		return false
	}
	switch pe.Code {
	case "40001", "40P01": // serialization_failure, deadlock_detected
		return true
	case "23505": // unique_violation: two of them made the same thing
		return true
	case "23503": // foreign_key_violation: a site or an address space was deleted meanwhile
		return true
	}
	return false
}

// Tx is a transaction on one organization's inventory. It's the identity.Loader that the
// engine reads through, and it locks what it returns until the transaction ends: everyone
// who changes devices or addresses goes through here, so they take turns.
type Tx struct {
	pgx.Tx
	// Set only across saved poll settlement and its lookup correlation.
	lookups *Polls
	org     identity.OrgID
	cfg     Config
	out     outbox.Batch
	// events go into the events log and to out, at the end: whether anybody should hear of them can depend on what
	// the transaction does after them.
	events []*eventsv1.Event
	// claims has the start of each pending claim that was read.
	claims map[identity.AddrKey]time.Time
	// reindexed are the devices whose version has gone up already, and touched those that
	// still need it to.
	reindexed, touched map[string]bool
	// undoing is the record of the merge that's being undone.
	undoing  *Record
	undoneAt time.Time
	mergedAt time.Time
	// changedSince is from when on that can have changed anything, see ChangedSince.
	changedSince time.Time
	// newMACs are the devices with MAC addresses that no device had before this change, and turnedOn is what chosen.Known has returned for it.
	newMACs, turnedOn []string
}

// Event sends an event, and writes it to the events log.
func (t *Tx) Event(ev *eventsv1.Event) {
	ev.OrgId = string(t.org)
	if ev.GetEventId() == "" {
		ev.EventId = db.NewID()
	}
	t.events = append(t.events, ev)
}

// Touch says that something the search index shows about a device has changed, other than
// through Write. The device gets a new version and an index trigger.
func (t *Tx) Touch(id identity.DeviceID) { t.touched[string(id)] = true }

// finish writes what was collected along the way.
func (t *Tx) finish(ctx context.Context) error {
	if t.lookups != nil {
		return identity.ErrBindingsChanged
	}
	var ids []string
	for id := range t.touched {
		if !t.reindexed[id] {
			ids = append(ids, id)
		}
	}
	if len(ids) > 0 {
		slices.Sort(ids)
		if _, err := t.Exec(ctx, `UPDATE devices SET version = version + 1, indexed_last_seen = last_seen
			WHERE org_id = $1 AND device_id = ANY($2)`, t.org, ids); err != nil {
			return fmt.Errorf("inventory: giving devices a new version: %w", err)
		}
		for _, id := range ids {
			t.out.IndexDevice(string(t.org), id)
		}
	}
	if err := t.quietVisitors(ctx); err != nil {
		return err
	}
	for _, ev := range t.events {
		t.out.Event(ev)
	}
	if err := t.logEvents(ctx); err != nil {
		return err
	}
	return t.out.Write(ctx, t.Tx)
}

func (t *Tx) logEvents(ctx context.Context) error {
	if len(t.events) == 0 {
		return nil
	}
	rows := make([][]any, len(t.events))
	for i, ev := range t.events {
		b, err := proto.Marshal(ev)
		if err != nil {
			return fmt.Errorf("inventory: %w", err)
		}
		rows[i] = []any{ev.GetOrgId(), ev.GetEventId(), ev.GetOccurredAt().AsTime(), wire.EventType(ev), ev.DeviceId, ev.GetBaseline(), b}
	}
	if _, err := t.CopyFrom(ctx, pgx.Identifier{"events"},
		[]string{"org_id", "event_id", "occurred_at", "type", "device_id", "baseline", "event"}, pgx.CopyFromRows(rows)); err != nil {
		return fmt.Errorf("inventory: writing the events log: %w", err)
	}
	return nil
}
