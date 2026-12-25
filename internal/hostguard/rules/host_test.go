package rules_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
)

// validHost returns a new host with something in every field.
func validHost() rules.Host {
	return rules.Host{
		Management: []string{"eno1"},
		VLANs:      []string{"vlan10", "vlan20"},
		Worker: &rules.Worker{
			Bridge:    "panoptes-worker",
			NATS:      []netip.AddrPort{addrPort("192.0.2.10:4222")},
			Agent:     []netip.AddrPort{addrPort("192.0.2.10:8444")},
			Resolvers: []netip.Addr{addr("192.0.2.1")},
			Central:   []netip.Addr{addr("192.0.2.11")},
			VLANs:     []string{"vlan10"},
			Routed:    []rules.Route{route("198.51.100.0/24", "eno1")},
		},
	}
}

func TestValidHost(t *testing.T) {
	t.Parallel()
	if err := validHost().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidHosts(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change func(*rules.Host)
		want   string
	}{
		"no management interface": {
			func(h *rules.Host) { h.Management = nil },
			"list at least one",
		},
		"management interface guarded as a VLAN": {
			func(h *rules.Host) { h.VLANs = append(h.VLANs, "eno1") },
			"would lock you out",
		},
		"interface listed twice": {
			func(h *rules.Host) { h.VLANs = append(h.VLANs, "vlan10") },
			"vlan10 is listed twice",
		},
		"wildcard interface": {
			func(h *rules.Host) { h.VLANs = []string{"vlan*"} },
			"isn't an interface name",
		},
		"quote in an interface name": {
			func(h *rules.Host) { h.VLANs = []string{`a" accept`} },
			"isn't an interface name",
		},
		"newline after an interface name": {
			func(h *rules.Host) { h.VLANs = []string{"vlan10\n"} },
			"isn't an interface name",
		},
		"interface name too long": {
			func(h *rules.Host) { h.VLANs = []string{"sixteen-letters-"} },
			"isn't an interface name",
		},
		"empty interface name": {
			func(h *rules.Host) { h.Management = []string{""} },
			"isn't an interface name",
		},
		"loopback as a VLAN": {
			func(h *rules.Host) { h.VLANs = []string{"lo"} },
			`"lo" can't be used`,
		},
		"a sysctl directory as a VLAN": {
			func(h *rules.Host) { h.VLANs = []string{"all"} },
			`"all" can't be used`,
		},
		"bridge is a management interface": {
			func(h *rules.Host) { h.Worker.Bridge = "eno1" },
			"also a management or VLAN interface",
		},
		"bridge is a VLAN interface": {
			func(h *rules.Host) { h.Worker.Bridge = "vlan20" },
			"also a management or VLAN interface",
		},
		"no bridge": {
			func(h *rules.Host) { h.Worker.Bridge = "" },
			"worker bridge",
		},
		"no NATS": {
			func(h *rules.Host) { h.Worker.NATS = nil },
			"worker NATS: list at least one",
		},
		"no agent endpoint": {
			func(h *rules.Host) { h.Worker.Agent = nil },
			"worker agent endpoint: list at least one",
		},
		"NATS without a port": {
			func(h *rules.Host) { h.Worker.NATS = []netip.AddrPort{addrPort("192.0.2.10:0")} },
			"has no port",
		},
		"missing NATS address": {
			func(h *rules.Host) { h.Worker.NATS = []netip.AddrPort{{}} },
			"an address is missing",
		},
		"NATS on loopback": {
			func(h *rules.Host) { h.Worker.NATS = []netip.AddrPort{addrPort("127.0.0.1:4222")} },
			"never reaches",
		},
		"resolver is a local stub": {
			func(h *rules.Host) { h.Worker.Resolvers = []netip.Addr{addr("127.0.0.53")} },
			"never reaches",
		},
		"resolver with a zone": {
			func(h *rules.Host) { h.Worker.Resolvers = []netip.Addr{addr("fe80::1%eno1")} },
			"plain IPv4 or IPv6",
		},
		"mapped central address": {
			func(h *rules.Host) { h.Worker.Central = []netip.Addr{addr("::ffff:192.0.2.11")} },
			"plain IPv4 or IPv6",
		},
		"worker VLAN that isn't guarded": {
			func(h *rules.Host) { h.Worker.VLANs = []string{"vlan30"} },
			"vlan30 isn't one of the VLAN interfaces",
		},
		"default route": {
			func(h *rules.Host) { h.Worker.Routed = []rules.Route{route("0.0.0.0/0", "eno1")} },
			"too wide",
		},
		"IPv6 default route": {
			func(h *rules.Host) { h.Worker.Routed = []rules.Route{route("::/0", "eno1")} },
			"too wide",
		},
		"host bits in a range": {
			func(h *rules.Host) { h.Worker.Routed = []rules.Route{route("198.51.100.7/24", "eno1")} },
			"did you mean 198.51.100.0/24",
		},
		"mapped range": {
			func(h *rules.Host) { h.Worker.Routed = []rules.Route{route("::ffff:198.51.100.0/120", "eno1")} },
			"as an IPv4 range",
		},
		"missing range": {
			func(h *rules.Host) { h.Worker.Routed = []rules.Route{{Interface: "eno1"}} },
			"is missing",
		},
		"loopback range": {
			func(h *rules.Host) { h.Worker.Routed = []rules.Route{route("127.0.0.0/16", "eno1")} },
			"never reaches",
		},
		"metadata range": {
			func(h *rules.Host) { h.Worker.Routed = []rules.Route{route("169.254.169.254/32", "eno1")} },
			"never reaches",
		},
		"metadata range in public space": {
			func(h *rules.Host) { h.Worker.Routed = []rules.Route{route("168.63.129.16/32", "eno1")} },
			"never reaches",
		},
		"range through a VLAN interface": {
			func(h *rules.Host) { h.Worker.Routed = []rules.Route{route("198.51.100.0/24", "vlan10")} },
			"goes through the VLAN interface vlan10",
		},
		"range through the worker's bridge": {
			func(h *rules.Host) {
				h.Worker.Routed = []rules.Route{route("198.51.100.0/24", "panoptes-worker")}
			},
			"worker's own bridge",
		},
		"range without an interface": {
			func(h *rules.Host) { h.Worker.Routed = []rules.Route{route("198.51.100.0/24", "")} },
			"isn't an interface name",
		},
		"range listed twice": {
			func(h *rules.Host) { h.Worker.Routed = append(h.Worker.Routed, h.Worker.Routed[0]) },
			"listed twice",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := validHost()
			tc.change(&h)
			table, err := rules.Table(h)
			if err == nil {
				t.Fatalf("accepted, want an error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to contain %q", err, tc.want)
			}
			if table != "" {
				t.Errorf("a table came with the error:\n%s", table)
			}
		})
	}
}

// TestValidateReportsEverything: a new installation shouldn't find its mistakes one
// restart at a time.
func TestValidateReportsEverything(t *testing.T) {
	t.Parallel()
	h := validHost()
	h.Management = nil
	h.Worker.NATS = nil
	h.Worker.VLANs = []string{"vlan99"}
	err := h.Validate()
	if err == nil {
		t.Fatal("accepted")
	}
	for _, want := range []string{"management interfaces", "worker NATS", "vlan99"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
}
