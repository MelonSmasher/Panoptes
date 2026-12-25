//go:build netns

package hostguard

import (
	"testing"

	"github.com/melonsmasher/panoptes/internal/netnstest"
)

// These load the table with nft rather than with a guard, because the guard can't change
// the ARP settings in a test container. The VM tests run the same lab with IPv6 forwarding,
// and with a guard.

func TestNetnsEnforcement(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	enforcement(t, false)
}

func TestNetnsEnforcementWithPublishedPorts(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	published(t, false)
}
