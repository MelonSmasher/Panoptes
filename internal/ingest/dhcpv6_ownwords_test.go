package ingest

import (
	"net/netip"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
)

func TestDHCPv6OwnWordsClientOnly(t *testing.T) {
	t.Parallel()
	now := time.Date(2020, 1, 5, 10, 0, 0, 0, time.UTC)
	clientMAC := identity.MAC{0x02, 0x00, 0x5e, 0x00, 0x53, 0x10}
	vrrpMAC := identity.MAC{0x00, 0x00, 0x5e, 0x00, 0x01, 0x0a}
	clientIP := netip.MustParseAddr("fe80::10")
	linkIP := netip.MustParseAddr("2001:db8::1").AsSlice()
	peerIP := netip.MustParseAddr("fe80::10").AsSlice()

	run := func(mac identity.MAC, ev *envelopev1.Dhcpv6Event) int {
		e := newEvidence("org-example", now, &network{}, &Config{}, nil)
		h := heard{
			origin: origin{org: "org-example", site: "site-example", eye: "eye-1"},
			space:  "space-1", iface: "eth0", at: now, received: now, srcMAC: mac, srcIP: clientIP,
		}
		e.addDHCPv6(h, ev)
		got := e.ownWords(nil, nil)
		return len(got)
	}

	direct := &envelopev1.Dhcpv6Event{
		Type:              envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_SOLICIT,
		OptionRequestList: []uint32{24, 23, 17, 39},
		VendorClasses:     []*envelopev1.Dhcpv6VendorClass{{EnterpriseNumber: 311, Classes: []string{"MSFT 5.0"}}},
	}
	e := newEvidence("org-example", now, &network{}, &Config{}, nil)
	e.addDHCPv6(heard{
		origin: origin{org: "org-example", site: "site-example", eye: "eye-1"},
		space:  "space-1", iface: "eth0", at: now, received: now, srcMAC: clientMAC, srcIP: clientIP,
	}, direct)
	got := e.ownWords(nil, nil)
	if len(got) != 1 {
		t.Fatalf("direct client SOLICIT: got %d announcements, want 1", len(got))
	}
	if got[0].MAC != clientMAC || got[0].Kind != "dhcp" || got[0].V6Enterprise != "311" || got[0].V6Class != "MSFT 5.0" || got[0].V6Options != "24,23,17,39" {
		t.Fatalf("unexpected announcement: %+v", got[0])
	}

	// Relayed client message MUST NOT be attributed to the relay's MAC.
	relayed := &envelopev1.Dhcpv6Event{
		Type:              envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_SOLICIT,
		OptionRequestList: []uint32{24, 23, 17, 39},
		VendorClasses:     []*envelopev1.Dhcpv6VendorClass{{EnterpriseNumber: 311, Classes: []string{"MSFT 5.0"}}},
		RelayLinkIp:       linkIP,
		RelayPeerIp:       peerIP,
	}
	if n := run(clientMAC, relayed); n != 0 {
		t.Errorf("relayed SOLICIT produced %d announcements, want 0", n)
	}

	// Server messages MUST NOT be attributed as client requests.
	for _, msgType := range []envelopev1.Dhcpv6MessageType{
		envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_ADVERTISE,
		envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_REPLY,
		envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_RECONFIGURE,
		envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_RELEASE,
		envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_DECLINE,
	} {
		ev := &envelopev1.Dhcpv6Event{
			Type:              msgType,
			OptionRequestList: []uint32{24, 23, 17, 39},
			VendorClasses:     []*envelopev1.Dhcpv6VendorClass{{EnterpriseNumber: 311, Classes: []string{"MSFT 5.0"}}},
		}
		if n := run(clientMAC, ev); n != 0 {
			t.Errorf("%v produced %d announcements, want 0", msgType, n)
		}
	}

	// Virtual gateway MAC MUST NOT be attributed.
	if n := run(vrrpMAC, direct); n != 0 {
		t.Errorf("virtual gateway MAC produced %d announcements, want 0", n)
	}
}
