//go:build integration

package inventory

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
)

func TestIntegrationPlanPollOwners(t *testing.T) {
	t.Parallel()
	app := dbtest.New(t).App
	w := newTwin(t, app)
	must(t, app, insertDevice, "acme", "one", "mac", "active", "hq", nil)
	must(t, app, insertDevice, "acme", "two", "mac", "active", "branch", nil)
	must(t, app, `INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES
		('acme','00:00:5e:00:53:01','','one'),('acme','00:00:5e:00:53:01','lab','two')`)
	must(t, app, insertBinding, "b1", "lan", "192.0.2.1", "one", nil, nil)
	must(t, app, insertBinding, "b2", "lab", "192.0.2.2", "two", nil, nil)
	m := identity.MustParseMAC("00:00:5e:00:53:01")
	p := identity.Poll{Org: org, MACs: []identity.MAC{m}}
	// Use the real loader directly so the strict tracer sees both calls.
	if err := w.store.Try(t.Context(), org, func(ctx context.Context, tx *Tx) error {
		_, err := w.pg.LoadPoll(ctx, tx, p)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// A MAC seen at the address alone must include all its owners too.
	p.MACs = nil
	p.Seen = map[identity.MAC]identity.Seen{m: {Answering: start}}
	if err := w.store.Try(t.Context(), org, func(ctx context.Context, tx *Tx) error {
		l := &orderedDeviceLoader{Tx: tx, t: t}
		_, err := w.pg.LoadPoll(ctx, l, p)
		want := []identity.AddrKey{{Space: "lab", IP: netip.MustParseAddr("192.0.2.2")}, {Space: "lan", IP: netip.MustParseAddr("192.0.2.1")}}
		if len(l.batches) != 1 || !slices.Equal(l.batches[0], want) {
			t.Errorf("address lock batches %v, want one batch %v", l.batches, want)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// Force a second transaction to commit just after the first set of owner IDs
// has been read. An empty initial plan skips the call to Devices entirely.
type afterOwnerPlan struct {
	*Tx
	change func()
}

func (l *afterOwnerPlan) PlanPollOwners(ctx context.Context, org identity.OrgID, macs []identity.MAC) ([]identity.DeviceID, error) {
	owners, err := l.Tx.PlanPollOwners(ctx, org, macs)
	if err == nil && l.change != nil {
		l.change()
		l.change = nil
	}
	return owners, err
}

func TestIntegrationPollOwnerChanged(t *testing.T) {
	t.Parallel()
	t.Run("new owner", func(t *testing.T) { checkChangedOwner(t, false) })
	t.Run("transfer", func(t *testing.T) { checkChangedOwner(t, true) })
}

func checkChangedOwner(t *testing.T, transfer bool) {
	app := dbtest.New(t).App
	w := newTwin(t, app)
	must(t, app, insertDevice, "acme", "one", "mac", "active", "hq", nil)
	must(t, app, insertDevice, "acme", "two", "mac", "active", "hq", nil)
	const put = `INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ('acme','00:00:5e:00:53:01','',$1)`
	if transfer {
		must(t, app, put, "one")
	}
	m := identity.MustParseMAC("00:00:5e:00:53:01")
	p := identity.Poll{Org: org, Space: "lan", Site: "hq", At: start, MACs: []identity.MAC{m},
		Seen: map[identity.MAC]identity.Seen{m: {Answering: start}}}
	tries := 0
	err := w.store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
		tries++
		l := &afterOwnerPlan{Tx: tx}
		if tries == 1 {
			// Neither owner has a binding, so a binding recheck alone misses this change.
			l.change = func() {
				if transfer {
					must(t, app, `UPDATE device_macs SET device_id = 'two' WHERE org_id = 'acme' AND device_id = 'one'`)
				} else {
					must(t, app, put, "two")
				}
			}
		}
		st, err := w.pg.LoadPoll(ctx, l, p)
		if err != nil {
			return err
		}
		id, _, err := w.pg.ApplyPoll(st, p, start)
		if err == nil && id != "two" {
			t.Errorf("got %s, want the current owner two", id)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if tries != 2 {
		t.Errorf("loading the new owner took %d transactions, want 2", tries)
	}
}
