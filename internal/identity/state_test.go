package identity_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/identity/identitytest"
)

func TestNewChecksItsConfig(t *testing.T) {
	t.Parallel()
	if _, err := identity.New(identity.Config{}); err == nil {
		t.Error("New accepted a config without NewID")
	}
	if _, err := identity.New(identity.Config{NewID: func() string { return "x" }, Window: -1}); err == nil {
		t.Error("New accepted a negative window")
	}
}

func TestStateIsForOneBatch(t *testing.T) {
	t.Parallel()
	l, ctx := newLab(t), context.Background()
	b := identity.Batch{Org: "org1", Now: at(0), Observations: []identity.Observation{arp(0, ip1, macA)}}
	st, err := l.eng.Load(ctx, l.store, b)
	if err != nil {
		t.Fatal(err)
	}
	other := b
	other.Org = "org2"
	if _, err := l.eng.Apply(st, other); err == nil {
		t.Error("Apply accepted another organization's batch")
	}
	other = b
	other.Observations = []identity.Observation{arp(0, ip2, macA)}
	if _, err := l.eng.Apply(st, other); !errors.Is(err, identity.ErrNotLoaded) {
		t.Errorf("a batch the state wasn't loaded for: %v, want ErrNotLoaded", err)
	}
	if _, err := l.eng.Apply(st, b); err == nil {
		t.Error("Apply accepted a state that had been used")
	}
}

// loader wraps a store, to break it or to watch what it's asked for.
type loader struct {
	*identitytest.Store
	macs        []identity.MAC
	ids         []identity.DeviceID
	hideDevices bool
	fail        error
}

func (l *loader) Devices(ctx context.Context, org identity.OrgID, macs []identity.MAC, ids []identity.DeviceID) ([]identity.Device, error) {
	l.macs, l.ids = append(l.macs, macs...), append(l.ids, ids...)
	if l.hideDevices || l.fail != nil {
		return nil, l.fail
	}
	return l.Store.Devices(ctx, org, macs, ids)
}

func TestLoadReadsOnlyWhatTheBatchTouches(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(0, ip2, macB), arp(0, ip3, macC))
	b := identity.Batch{Org: "org1", Now: at(30), Observations: []identity.Observation{arp(30, ip2, macC)}}

	keys := l.eng.Keys(b)
	l.want("addresses", keys.Addrs, []identity.AddrKey{key(ip2)})
	l.want("MACs", keys.MACs, []identity.MAC{mac(macC)})
	l.want("since", keys.Since, at(30).Add(-2*window))

	w := &loader{Store: l.store}
	if _, err := l.eng.Load(context.Background(), w, b); err != nil {
		t.Fatal(err)
	}
	// Whether the address is contested depends on whose the MACs seen there lately are.
	l.want("devices by MAC", w.macs, []identity.MAC{mac(macB), mac(macC)})
	l.want("devices by ID: the address's holder", w.ids, []identity.DeviceID{l.device(macB).ID})
}

func TestLoadReportsBrokenRows(t *testing.T) {
	t.Parallel()
	l, ctx := newLab(t), context.Background()
	l.apply(arp(0, ip1, macA))
	b := identity.Batch{Org: "org1", Now: at(5), Observations: []identity.Observation{arp(5, ip1, macA)}}

	if _, err := l.eng.Load(ctx, &loader{Store: l.store, hideDevices: true}, b); !errors.Is(err, identity.ErrNotLoaded) {
		t.Errorf("a binding whose device is missing: %v, want ErrNotLoaded", err)
	}
	broken := errors.New("connection lost")
	if _, err := l.eng.Load(ctx, &loader{Store: l.store, fail: broken}, b); !errors.Is(err, broken) {
		t.Errorf("a failing query: %v, want its error", err)
	}

	dup := l.holder(ip1)
	dup.ID = "dup"
	l.store.PutBinding(dup)
	if _, err := l.eng.Load(ctx, l.store, b); err == nil {
		t.Error("Load accepted two open bindings at one address")
	}
	dup.ClosedAt = at(1)
	l.store.PutBinding(dup)

	d := l.device(macA)
	d.ID = "twin"
	l.store.PutDevice(d)
	if _, err := l.eng.Load(ctx, l.store, b); err == nil {
		t.Error("Load accepted a MAC with two devices")
	}
}

// An empty batch is allowed, and does nothing when nothing is due.
func TestEmptyBatch(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	if ch := l.batch(identity.Batch{Org: "org1", Now: at(0).Add(time.Hour)}); !ch.Empty() {
		t.Errorf("an empty batch changed something: %s", show(ch))
	}
}
