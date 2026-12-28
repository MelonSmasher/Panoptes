package inventory

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

func TestPollClaimsConsumeOnlyReservedAddresses(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("192.0.2.1")
	a := identity.AddrKey{Space: "a", IP: ip}
	b := identity.AddrKey{Space: "b", IP: ip}
	existing := identity.AddrKey{Space: "a", IP: ip.Next()}
	plan := func() *Polls {
		return &Polls{rows: map[identity.AddrKey]bool{a: true, b: true, existing: false}}
	}
	if err := plan().Check(a, b); err != nil {
		t.Fatalf("all newly reserved addresses were claimed: %v", err)
	}
	if err := plan().Check(a, a); !errors.Is(err, identity.ErrBindingsChanged) {
		t.Fatalf("a duplicate must not consume the same IP in another space: %v", err)
	}
	if err := plan().Check(a, b, identity.AddrKey{Space: "c", IP: ip}); !errors.Is(err, identity.ErrBindingsChanged) {
		t.Fatalf("unreserved claim: %v", err)
	}
}

func TestPlannedLookupsRejectUnexpectedReadsBeforeSQL(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	tx := &Tx{}
	key := identity.AddrKey{Space: "a", IP: netip.MustParseAddr("192.0.2.1")}
	keys := identity.Keys{Addrs: []identity.AddrKey{key}}
	if rows, planned, err := tx.PlannedLookups(ctx, keys); planned || rows != nil || err != nil {
		t.Fatalf("ordinary lookup should use the normal loader: %v, %t, %v", rows, planned, err)
	}

	// A late lookup in another address space cannot use the reservation,
	// even if the IP is identical. No database call can safely wait here.
	p := &Polls{Tx: tx, rows: map[identity.AddrKey]bool{key: true}}
	p.ExpectLookups(nil)
	if _, err := tx.Addresses(ctx, keys); !errors.Is(err, identity.ErrBindingsChanged) {
		t.Fatalf("unplanned read during settlement: %v", err)
	}
	keys.Addrs[0].Space = "b"
	if _, planned, err := tx.PlannedLookups(ctx, keys); !planned || !errors.Is(err, identity.ErrBindingsChanged) {
		t.Fatalf("new address space should force a retry: planned=%t, err=%v", planned, err)
	}
	if err := tx.finish(ctx); !errors.Is(err, identity.ErrBindingsChanged) {
		t.Fatalf("failed lookup must leave the plan incomplete: %v", err)
	}
}

func TestSiblingPreviewRejectsNewOwnersAndInterfaces(t *testing.T) {
	t.Parallel()
	// Only the saved owner is predictable before taking the device locks.
	// A new record or new MACs need the ordinary path before any reads.
	tx := &Tx{}
	for _, poll := range []identity.Poll{
		{},
		{Device: "one", MACs: []identity.MAC{{2, 0, 0, 0, 0, 1}}},
	} {
		changes, _, err := tx.ChangesSibling(t.Context(), &identity.Engine{}, poll, time.Time{}, new(SplitNames))
		if changes || !errors.Is(err, identity.ErrBindingsChanged) {
			t.Errorf("preview of %q with %d MACs: got %t, %v, want a retry", poll.Device, len(poll.MACs), changes, err)
		}
	}
}
