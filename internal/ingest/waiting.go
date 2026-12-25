package ingest

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Every batch also settles what has waited for long enough at addresses that it says nothing about. If that
// fails for a reason of its own, then so does every batch from then on, and the messages would pay for it, one
// after the other. So when something fails that isn't the database's fault, what's waiting has to work on its
// own as well. If it doesn't, it waits a little longer, and the others go on without it. After a few tries it's
// put aside.

// waitsAtMost is how often what waits at an address may fail on its own.
const waitsAtMost = 3

// failure is an error of a batch, with the claims that the batch had read.
type failure struct {
	error
	claimed []identity.AddrKey
}

func (f *failure) Unwrap() error { return f.error }

// culprit is an address where something waits that can't be settled.
type culprit struct {
	inventory.Waiting
	why error
}

// settle settles the claims that have waited for long enough, and judges the contests that go on: all of them,
// or only those at some addresses.
func (i *Ingest) settle(ctx context.Context, tx *inventory.Tx, org string, now time.Time, only []identity.AddrKey) error {
	n, err := loadNetwork(ctx, tx, org)
	if err != nil {
		return err
	}
	var from identity.Loader = tx
	if only != nil {
		from = narrow{tx, only}
	}
	b, engine := identity.Batch{Org: identity.OrgID(org), Now: now}, i.engineFor(n)
	st, err := engine.Load(ctx, from, b)
	if err != nil {
		return err
	}
	ch, err := engine.Apply(st, b)
	if err != nil {
		return err
	}
	return tx.Write(ctx, ch)
}

// narrow reads no other addresses than some.
type narrow struct {
	*inventory.Tx
	keys []identity.AddrKey
}

func (n narrow) Addresses(ctx context.Context, keys identity.Keys) ([]identity.Address, error) {
	keys.Addrs, keys.DueBy, keys.Timer = n.keys, time.Time{}, false
	return n.Tx.Addresses(ctx, keys)
}

// sortOut finds out whether a batch failed because of what's waiting, and gets that out of the way. What works on
// its own is settled if it's time for that. It reports whether another try is worth it.
func (i *Ingest) sortOut(ctx context.Context, org string, now time.Time, why error) bool {
	if ctx.Err() != nil || passing(why) {
		return false
	}
	var f *failure
	var claimed []identity.AddrKey
	if errors.As(why, &f) {
		claimed = f.claimed
	}
	list, err := i.store.Waiting(ctx, identity.OrgID(org), now, claimed)
	var found []culprit
	if err == nil {
		early := func(w inventory.Waiting) bool { return w.Until.After(now) }
		found, err = i.culprits(ctx, org, now, slices.DeleteFunc(slices.Clone(list), early), i.store.Update)
		if rest := slices.DeleteFunc(list, func(w inventory.Waiting) bool { return !early(w) }); err == nil && len(rest) > 0 {
			// The batch would have settled these before their time. They're only tried, as of when that's over.
			at := slices.MaxFunc(rest, func(a, b inventory.Waiting) int { return a.Until.Compare(b.Until) }).Until
			var more []culprit
			more, err = i.culprits(ctx, org, at, rest, i.store.Try)
			found = append(found, more...)
		}
	}
	if err != nil {
		i.log.WarnContext(ctx, "couldn't look at what's waiting", "error", err)
	}
	moved := false
	for _, c := range found {
		if err := i.blame(ctx, org, now, c); err != nil {
			i.log.WarnContext(ctx, "couldn't get something out of the way that can't be settled", "ip", c.Key.IP, "address_space", c.Key.Space, "error", err)
			continue
		}
		moved = true
	}
	return moved
}

type transaction func(context.Context, identity.OrgID, func(context.Context, *inventory.Tx) error) error

// culprits returns what can't be settled. All of it is tried together first, and then in halves: there are
// thousands that wait at times, and hardly ever one that's bad. An error is one of the database.
func (i *Ingest) culprits(ctx context.Context, org string, now time.Time, list []inventory.Waiting, in transaction) ([]culprit, error) {
	if len(list) == 0 {
		return nil, nil
	}
	keys := make([]identity.AddrKey, len(list))
	for n, w := range list {
		keys[n] = w.Key
	}
	err := in(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error { return i.settle(ctx, tx, org, now, keys) })
	switch {
	case err == nil:
		return nil, nil
	case ctx.Err() != nil || passing(err):
		return nil, err
	case len(list) == 1:
		return []culprit{{list[0], err}}, nil
	}
	half := len(list) / 2
	first, err := i.culprits(ctx, org, now, list[:half], in)
	if err != nil {
		return first, err
	}
	second, err := i.culprits(ctx, org, now, list[half:], in)
	return append(first, second...), err
}

// blame gets something out of the way that can't be settled.
func (i *Ingest) blame(ctx context.Context, org string, now time.Time, c culprit) error {
	n := i.blamed.add(org, c.Key)
	about := []any{"org", org, "address_space", c.Key.Space, "ip", c.Key.IP, "tries", n, "error", c.why}
	if n < waitsAtMost {
		i.log.WarnContext(ctx, "what waits at an address can't be settled; trying again", about...)
		return i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
			return tx.Postpone(ctx, c.Key, now.Add(i.cfg.retry))
		})
	}
	if err := i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
		was, space, err := tx.Forget(ctx, c.Key)
		if err != nil || was == nil {
			return err
		}
		return i.aside.PutData(ctx, tx, org, "what was seen at "+c.Key.IP.String()+" in "+space, n, was)
	}); err != nil {
		return err
	}
	i.blamed.forget(org, c.Key)
	i.counters.add(map[string]int{"claim_" + string(ReasonFailed): 1})
	i.log.ErrorContext(ctx, "put aside what waits at an address, because it can't be settled", about...)
	return nil
}

// blamed counts how often what waits at an address has failed on its own.
type blamed struct {
	mu   sync.Mutex
	last map[blamedKey]strikes
}

type blamedKey struct {
	org string
	identity.AddrKey
}

type strikes struct {
	n    int
	last time.Time
}

// blamedFor is how long a failure counts. After that it was another one.
const blamedFor = time.Hour

func (b *blamed) add(org string, k identity.AddrKey) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	maps.DeleteFunc(b.last, func(_ blamedKey, s strikes) bool { return time.Since(s.last) > blamedFor })
	if b.last == nil {
		b.last = map[blamedKey]strikes{}
	}
	n := b.last[blamedKey{org, k}].n + 1
	b.last[blamedKey{org, k}] = strikes{n, time.Now()}
	return n
}

func (b *blamed) forget(org string, k identity.AddrKey) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.last, blamedKey{org, k})
}
