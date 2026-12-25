//go:build integration

package inventory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// A try says whether something would work, to the last step, and changes nothing.
func TestIntegrationATryChangesNothing(t *testing.T) {
	t.Parallel()
	pool := dbtest.New(t).App
	w := newTwin(t, pool)
	apply := func(ctx context.Context, tx *Tx) error {
		b := seen(macs[0], ips[0], start)
		st, err := w.pg.Load(ctx, tx, b)
		if err != nil {
			return err
		}
		ch, err := w.pg.Apply(st, b)
		if err != nil {
			return err
		}
		return tx.Write(ctx, ch)
	}
	count := func(table string) (n int) {
		t.Helper()
		if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM `+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if err := w.store.Try(t.Context(), org, apply); err != nil {
		t.Errorf("a try: %v", err)
	}
	for _, table := range []string{"devices", "bindings", "events", "outbox"} {
		if n := count(table); n != 0 {
			t.Errorf("%d rows in %s after a try", n, table)
		}
	}
	bad := errors.New("it doesn't work")
	if err := w.store.Try(t.Context(), org, func(context.Context, *Tx) error { return bad }); !errors.Is(err, bad) {
		t.Errorf("a try that fails says %v", err)
	}
	// What only fails when the events are written fails a try as well.
	if err := w.store.Try(t.Context(), "nobody", func(_ context.Context, tx *Tx) error {
		tx.out.IndexDevice("nobody", "")
		return nil
	}); err == nil {
		t.Error("a try didn't notice what fails at the very end")
	}
	if err := w.store.Update(t.Context(), org, apply); err != nil || count("devices") != 1 {
		t.Errorf("for real: %v, and there are %d devices", err, count("devices"))
	}
}

// The evidence can be older than the end of its site. The device it's about has none then, whether it's new or not.
func TestIntegrationASiteThatIsGone(t *testing.T) {
	t.Parallel()
	pool := dbtest.New(t).App
	w := newTwin(t, pool)
	write := func(what string, mac identity.MAC, n int, site identity.SiteID) {
		t.Helper()
		b := seen(mac, ips[n], start)
		b.Observations[0].Site = site
		w.apply(t, what, b)
	}
	at := func() (sites int) {
		t.Helper()
		if err := pool.QueryRow(t.Context(), `SELECT count(site_id) FROM devices`).Scan(&sites); err != nil {
			t.Fatal(err)
		}
		return sites
	}
	write("a device at a site", macs[0], 0, "hq")
	if n := at(); n != 1 {
		t.Fatalf("%d devices have a site, want 1", n)
	}
	b := seen(macs[0], ips[0], start.Add(time.Minute))
	b.Observations[0].Site, b.Now = "gone", start.Add(time.Minute)
	if _, err := w.do(t, "the same one at a site that's gone", func(e *identity.Engine, l identity.Loader) (*identity.Changes, error) {
		st, err := e.Load(t.Context(), l, b)
		if err != nil {
			return nil, err
		}
		return e.Apply(st, b)
	}); err != nil {
		t.Fatal(err)
	}
	if n := at(); n != 0 {
		t.Errorf("%d devices have a site after that", n)
	}
	write("a new one there", macs[1], 1, "gone")
	if n := at(); n != 0 {
		t.Errorf("%d devices have a site after that", n)
	}
}
