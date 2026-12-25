package identity_test

import (
	"context"
	"errors"
	"testing"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// The absence rules decide that a binding is over and that a device is stale. The engine
// carries that out.
func TestApplyAbsence(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(10, ip2, macA))
	id, b := l.device(macA).ID, l.holder(ip1)

	early := identity.Absence{Org: "org1", Stale: []identity.Staleness{{Device: id, At: at(90)}}}
	st, err := l.eng.LoadAbsence(context.Background(), l.store, early)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.eng.ApplyAbsence(st, early, at(90)); !errors.Is(err, identity.ErrStillHeld) {
		t.Errorf("a device with open bindings went stale: %v, want ErrStillHeld", err)
	}

	l.closeAbsent(ip1, 60)
	l.want("bindings", l.history(ip1), "0a[0-60]")
	ch := l.closeAbsent(ip2, 70)
	l.want("index trigger", ch.Devices[0].Reindex, true)
	ch = l.goStale(id, 70)
	l.want("events", ch.Events, []identity.Event{{Type: identity.EventStale, Device: id, At: at(70), LastSeen: at(10)}})
	l.want("status", l.device(macA).Status, identity.StatusStale)

	// Deciding the same again changes nothing.
	again := l.absence(80, identity.Absence{
		Closed: []identity.Closure{{Binding: b.ID, Addr: b.Addr, At: at(80)}}, Stale: []identity.Staleness{{Device: id, At: at(80)}},
	})
	l.want("a second time", again.Empty(), true)
}
