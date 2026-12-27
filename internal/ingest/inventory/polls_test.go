package inventory

import (
	"errors"
	"net/netip"
	"testing"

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
