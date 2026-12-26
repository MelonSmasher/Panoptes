package eye

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/melonsmasher/panoptes/internal/snmp"
)

// Behind a router and over IPv6, nobody can see who has an address. The poller has its own word for that, and goes on by it: an engine ID that's
// made from the address is enough there.
func TestReadingBehindARouter(t *testing.T) {
	t.Parallel()
	for _, ip := range []string{"198.51.100.1", "2001:db8::1"} {
		if all, err := (&service{}).reading().WhoHasAll(t.Context(), netip.MustParseAddr(ip)); !errors.Is(err, snmp.ErrNotAttached) {
			t.Errorf("%s: %v, %v, want %v", ip, all, err, snmp.ErrNotAttached)
		}
	}
}
