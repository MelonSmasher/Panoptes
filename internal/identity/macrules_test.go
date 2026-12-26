package identity

import (
	"net/netip"
	"testing"
)

func TestClassifyMAC(t *testing.T) {
	t.Parallel()
	extra, err := ParseMACPrefix("02:00:5e")
	if err != nil {
		t.Fatal(err)
	}
	builtin, custom := NewMACRules(), NewMACRules(extra)
	for _, tc := range []struct {
		name, mac       string
		builtin, custom MACClass
	}{
		{"manufacturer-assigned", "00:00:5e:00:53:01", MACUniversal, MACUniversal},
		{"randomized phone", "da:a1:19:00:00:01", MACRandomized, MACRandomized},
		{"QEMU and KVM", "52:54:00:00:00:01", MACKnownLocal, MACKnownLocal},
		{"near QEMU's prefix", "52:54:01:00:00:01", MACRandomized, MACRandomized},
		{"Docker", "02:42:c0:00:02:01", MACKnownLocal, MACKnownLocal},
		{"NLB unicast mode", "02:bf:c0:00:02:01", MACKnownLocal, MACKnownLocal},
		{"NLB multicast mode", "03:bf:c0:00:02:01", MACKnownLocal, MACKnownLocal},
		{"a stack of Extreme's", "02:04:96:00:53:01", MACKnownLocal, MACKnownLocal},
		{"near a stack's", "02:04:97:00:53:01", MACRandomized, MACRandomized},
		{"like another maker's", "02:00:0c:00:53:01", MACRandomized, MACRandomized},
		{"configured prefix", "02:00:5e:00:00:01", MACRandomized, MACKnownLocal},
	} {
		m := MustParseMAC(tc.mac)
		if got := builtin.Classify(m); got != tc.builtin {
			t.Errorf("%s: built-in rules say %v, want %v", tc.name, got, tc.builtin)
		}
		if got := custom.Classify(m); got != tc.custom {
			t.Errorf("%s: configured rules say %v, want %v", tc.name, got, tc.custom)
		}
	}
}

func TestMACFilter(t *testing.T) {
	t.Parallel()
	r := NewMACRules()
	for _, tc := range []struct {
		name, mac, ip string
		want          DropReason
	}{
		{"ordinary", "00:00:5e:00:53:01", "192.0.2.1", ""},
		{"randomized", "da:a1:19:00:00:01", "192.0.2.1", ""},
		{"zero", "00:00:00:00:00:00", "192.0.2.1", DropZeroMAC},
		{"broadcast", "ff:ff:ff:ff:ff:ff", "192.0.2.1", DropBroadcastMAC},
		{"IPv4 multicast", "01:00:5e:00:00:fb", "192.0.2.1", DropMulticastMAC},
		{"IPv6 multicast", "33:33:00:00:00:01", "2001:db8::1", DropMulticastMAC},
		{"LLDP", "01:80:c2:00:00:0e", "", DropMulticastMAC},
		{"NLB multicast mode", "03:bf:c0:00:02:01", "192.0.2.1", ""},
		{"NLB multicast mode in a forwarding table", "03:bf:c0:00:02:01", "", ""},
		{"NLB IGMP mode", "01:00:5e:7f:02:01", "192.0.2.1", ""},
		{"NLB IGMP mode, mapped address", "01:00:5e:7f:02:01", "::ffff:192.0.2.1", ""},
		{"NLB IGMP mode, another address", "01:00:5e:7f:02:01", "192.0.2.9", DropMulticastMAC},
		{"SSDP's group in a forwarding table", "01:00:5e:7f:ff:fa", "", DropMulticastMAC},
		{"SSDP's group with its own address", "01:00:5e:7f:ff:fa", "239.255.255.250", DropMulticastMAC},
	} {
		var ip netip.Addr
		if tc.ip != "" {
			ip = netip.MustParseAddr(tc.ip)
		}
		got, dropped := r.Filter(MustParseMAC(tc.mac), ip)
		if got != tc.want || dropped != (tc.want != "") {
			t.Errorf("%s: Filter = %q, %v; want %q", tc.name, got, dropped, tc.want)
		}
	}
}

func TestVirtualGatewayMACs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		mac  string
		want VirtualGateway
	}{
		{"00:00:5e:00:01:0a", VirtualGateway{VRRPv4, 10}},
		{"00:00:5e:00:02:ff", VirtualGateway{VRRPv6, 255}},
		{"00:00:0c:07:ac:01", VirtualGateway{HSRPv1, 1}},
		{"00:00:0c:9f:f1:2c", VirtualGateway{HSRPv2, 300}},
		{"00:05:73:a0:01:2c", VirtualGateway{HSRPv2, 300}},
		{"00:00:5e:00:53:01", VirtualGateway{}}, // the documentation block
		{"00:00:0c:9f:e0:01", VirtualGateway{}},
		{"00:05:73:a0:10:01", VirtualGateway{}},
	} {
		got, ok := ParseVirtualGateway(MustParseMAC(tc.mac))
		if got != tc.want || ok != (tc.want != VirtualGateway{}) {
			t.Errorf("ParseVirtualGateway(%s) = %v, %v; want %v", tc.mac, got, ok, tc.want)
		}
	}
}

func TestNear(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		a, b string
		want bool
	}{
		{"00:00:5e:00:53:80", "00:00:5e:00:53:81", true},
		{"00:00:5e:00:53:c0", "00:00:5e:00:53:80", true},
		{"00:00:5e:00:53:c1", "00:00:5e:00:53:80", false},
		{"00:00:5e:00:53:ff", "00:00:5e:00:54:01", true},
		{"00:00:5e:00:53:80", "00:00:5f:00:53:80", false}, // another maker
		{"02:00:5e:00:53:80", "02:00:5e:00:53:81", false}, // anybody can make those up
		{"52:54:00:00:53:80", "52:54:00:00:53:81", false},
		{"00:50:56:00:53:80", "00:50:56:00:53:81", false}, // two guests of one host
		{"bc:24:11:00:53:80", "bc:24:11:00:53:81", false},
	} {
		if got := near(MustParseMAC(tt.a), MustParseMAC(tt.b)); got != tt.want {
			t.Errorf("whether %s is next to %s: %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
	if near(MAC{}, MAC{}) {
		t.Error("nobody is next to nobody")
	}
}

func TestGuestOf(t *testing.T) {
	t.Parallel()
	for mac, want := range map[string]string{
		"00:0c:29:00:53:80": "vmware", "00:50:56:00:53:80": "vmware", "00:50:56:3f:53:80": "vmware", "00:50:56:80:53:80": "vmware", "00:50:56:bf:53:80": "vmware",
		"00:50:56:40:53:80": "", "00:50:56:6a:53:80": "", "00:50:56:c0:00:08": "", // a host's
		"bc:24:11:00:53:80": "proxmox", "52:54:00:00:53:80": "kvm", "00:15:5d:00:53:80": "hyper-v", "00:16:3e:00:53:80": "other", "10:66:6a:00:53:80": "other", "08:00:27:00:53:80": "virtualbox",
		"50:6b:8d:80:53:80": "nutanix", "00:1c:42:00:53:80": "parallels", "58:9c:fc:00:53:80": "bhyve", "58:9c:fc:0f:53:80": "bhyve", "58:9c:fc:10:53:80": "", "58:9c:fc:20:53:80": "", "00:1a:4a:00:53:80": "kvm",
		"00:00:5e:00:53:80": "", "02:42:c0:00:02:01": "", "0a:00:27:00:00:00": "",
	} {
		if got := GuestOf(MustParseMAC(mac)); got != want {
			t.Errorf("%s is a guest of %q, want %q", mac, got, want)
		}
	}
}

func TestKin(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		a, b string
		want bool
	}{
		{"00:00:5e:00:53:80", "00:00:5e:00:53:80", true},
		{"00:00:5e:00:53:80", "00:00:5e:00:53:81", true},
		{"00:00:5e:00:53:80", "02:00:5e:00:53:80", true},
		{"0a:00:5e:00:53:80", "00:00:5e:00:53:80", true},
		{"02:00:5e:00:53:80", "0a:00:5e:00:53:80", false}, // neither is anybody's by itself
		{"00:00:5e:00:53:80", "02:00:5e:00:53:81", false},
		{"00:00:5e:00:53:80", "04:00:5e:00:53:80", false},
		{"52:54:00:00:53:80", "52:54:00:00:53:80", true},
	} {
		if got := kin(MustParseMAC(tt.a), MustParseMAC(tt.b)); got != tt.want {
			t.Errorf("whether %s is kin to %s: %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
	if kin(MAC{}, MAC{}) {
		t.Error("nobody is kin to nobody")
	}
}
