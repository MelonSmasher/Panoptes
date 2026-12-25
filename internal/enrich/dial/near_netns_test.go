//go:build netns

package dial

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/netnstest"
)

// OwnNets (used when there is no hostguard) must never return down interfaces, container bridges,
// proxy-ARP static dev routes, subnets carved out by a gateway route, or policy-routed networks.
// And a worker in a container (NearHops > 1) must not treat its own container network as a host LAN.
func TestNetnsOwnNetsSafety(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	host := netnstest.Current(t)
	peer := netnstest.New(t)
	downPeer := netnstest.New(t)
	containerPeer := netnstest.New(t)

	host.Run(t, "ip", "link", "set", "lo", "up")
	netnstest.Join(t, host, "eth0", peer, "lan0")
	netnstest.Join(t, host, "vlan30", downPeer, "eth0")
	downPeer.Run(t, "ip", "link", "set", "eth0", "down")

	// Custom-named container bridge with only a veth port.
	host.Run(t, "ip", "link", "add", "cnet0", "type", "bridge")
	netnstest.Join(t, host, "vethc0", containerPeer, "eth0")
	host.Run(t, "ip", "link", "set", "vethc0", "master", "cnet0")

	for _, args := range []string{
		"link add vlan20 type dummy",
		"link add docker0 type bridge",
		"link add panoptes-worker type bridge",
		"addr add 192.0.2.1/24 dev eth0",
		"addr add 203.0.113.1/24 dev vlan20",
		"addr add 198.18.1.1/24 dev vlan30",
		"addr add 172.17.0.1/16 dev docker0",
		"addr add 198.19.212.1/24 dev panoptes-worker",
		"addr add 198.18.2.1/24 dev cnet0",
		"link set eth0 up",
		"link set vlan30 up",
		"link set docker0 up",
		"link set panoptes-worker up",
		"link set cnet0 up",
		// Proxy ARP style interface route without a gateway.
		"route add 198.51.100.0/24 dev eth0",
	} {
		host.Run(t, "ip", strings.Fields(args)...)
	}
	ready(t, host, "eth0")

	has := func(cidr string) bool {
		return slices.Contains(OwnNets(), netip.MustParsePrefix(cidr))
	}

	if !has("192.0.2.0/24") {
		t.Fatalf("expected UP eth0 192.0.2.0/24 in OwnNets(), got %v", OwnNets())
	}
	for what, cidr := range map[string]string{
		"admin-down VLAN":              "203.0.113.0/24",
		"no-carrier VLAN":              "198.18.1.0/24",
		"docker0 bridge":               "172.17.0.0/16",
		"panoptes-worker bridge":       "198.19.212.0/24",
		"custom container veth bridge": "198.18.2.0/24",
		"proxy ARP static dev route":   "198.51.100.0/24",
	} {
		if has(cidr) {
			t.Errorf("%s (%s) must not be in OwnNets(), got %v", what, cidr, OwnNets())
		}
	}

	// Container worker (NearHops=2) without Config.Nets must not treat its own container eth0 as a host LAN.
	dContainer := dialer(t, Config{NearHops: 2}, job("192.0.2.10"))
	if why := dContainer.Near(netip.MustParseAddr("192.0.2.10")); why != "" {
		t.Errorf("container worker (NearHops=2) without hostguard treated own eth0 as near (%q)", why)
	}

	// More-specific gateway route inside 192.0.2.0/24 disqualifies it.
	host.Run(t, "ip", "route", "add", "192.0.2.128/25", "via", "192.0.2.254")
	if has("192.0.2.0/24") {
		t.Errorf("subnet with more-specific gateway route must not be in OwnNets(), got %v", OwnNets())
	}
	host.Run(t, "ip", "route", "del", "192.0.2.128/25", "via", "192.0.2.254")

	// Policy routing default route before main disqualifies 192.0.2.0/24.
	host.Run(t, "ip", "route", "add", "default", "via", "192.0.2.254", "table", "100")
	host.Run(t, "ip", "rule", "add", "pref", "100", "from", "all", "lookup", "100")
	if has("192.0.2.0/24") {
		t.Errorf("policy-routed subnet must not be in OwnNets(), got %v", OwnNets())
	}
}

// Web and DNS ports that came out of comparison as the device's own prove that a near host is near,
// while a transparent proxy, a captive portal, a router answering for others, or a far host behind a
// router stay far.
func TestNetnsWebAndDNSProof(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	near := netnstest.Current(t)
	wire := netnstest.New(t)
	nearHost := netnstest.New(t)
	router := netnstest.New(t)
	behind := netnstest.New(t)

	near.Run(t, "ip", "link", "set", "lo", "up")
	wire.Run(t, "ip", "link", "add", "br0", "type", "bridge", "mcast_snooping", "0")
	wire.Run(t, "ip", "link", "set", "br0", "up")
	for ns, port := range map[*netnstest.NS]string{near: "w0", nearHost: "nh0", router: "r0"} {
		netnstest.Join(t, ns, "eth0", wire, port)
		wire.Run(t, "ip", "link", "set", port, "master", "br0")
	}
	netnstest.Join(t, router, "lan1", behind, "eth0")

	near.AddAddr(t, "eth0", "192.0.2.3/24")
	nearHost.AddAddr(t, "eth0", "192.0.2.20/24")
	router.AddAddr(t, "eth0", "192.0.2.1/24")
	router.AddAddr(t, "lan1", "198.51.100.1/24")
	behind.AddAddr(t, "eth0", "198.51.100.20/24")

	near.Run(t, "ip", "route", "add", "default", "via", "192.0.2.1")
	nearHost.Run(t, "ip", "route", "add", "default", "via", "192.0.2.1")
	behind.Run(t, "ip", "route", "add", "default", "via", "198.51.100.1")

	ready(t, near, "eth0")
	ready(t, nearHost, "eth0")
	ready(t, router, "eth0")
	ready(t, router, "lan1")
	ready(t, behind, "eth0")

	httpSay := func(status, title string) func(net.Conn) {
		return func(c net.Conn) {
			_, _ = c.Read(make([]byte, 1024))
			body := "<title>" + title + "</title>"
			_, _ = fmt.Fprintf(c, "HTTP/1.1 %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, len(body), body)
		}
	}
	hold := func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }

	for _, addr := range []string{"192.0.2.20:80", "192.0.2.20:443", "192.0.2.20:53", "192.0.2.20:853", "192.0.2.20:25", "192.0.2.20:3128"} {
		serve(t, nearHost, addr, hold)
	}
	for _, addr := range []string{"198.51.100.20:80", "198.51.100.20:443", "198.51.100.20:53"} {
		serve(t, behind, addr, hold)
	}

	// Middleboxes on the router for adversarial tests.
	serve(t, router, "0.0.0.0:3128", httpSay("504 Gateway Timeout", "Proxy"))
	serve(t, router, "0.0.0.0:8088", httpSay("302 Found", "Captive Portal"))
	serve(t, router, "0.0.0.0:53", hold)

	elsewhere := func() []netip.Prefix { return nil }
	makeJob := func(target string, controls []*enrichv1.Control, exclusions ...string) *enrichv1.Job {
		j := job(append([]string{target}, exclusions...)...)
		j.Targets[0].Controls = controls
		j.Profile.TcpPorts = []*enrichv1.PortRange{{First: 1, Last: 9000}}
		j.Profile.ConnectTimeout = durationpb.New(500 * time.Millisecond)
		return j
	}
	ctl := func(ip string, alone bool) *enrichv1.Control {
		return &enrichv1.Control{Ip: netip.MustParseAddr(ip).AsSlice(), NobodyCanHave: alone}
	}
	svc := func(port uint32, proto string, compared bool) *enrichv1.Service {
		return &enrichv1.Service{Transport: enrichv1.Transport_TRANSPORT_TCP, Port: port, Protocol: proto, Compared: compared}
	}

	nearControls := []*enrichv1.Control{ctl("192.0.2.200", false), ctl("192.0.2.201", false)}
	farControls := []*enrichv1.Control{ctl("198.51.100.200", false), ctl("198.51.100.201", false)}

	// 1. Positive cases: near host with compared web or DNS ports proves near and bypasses the routed limit.
	for name, service := range map[string]*enrichv1.Service{
		"HTTP 80":   svc(80, "http", true),
		"HTTPS 443": svc(443, "https", true),
		"DNS 53":    svc(53, "dns", true),
		"DoT 853":   svc(853, "dns", true),
	} {
		t.Run("near/"+name, func(t *testing.T) {
			d := dialer(t, Config{Nets: elsewhere}, makeJob("192.0.2.20", nearControls))
			d.gate.SetRouted(map[string]int{"lan": 600}) // 10/s
			if d.Near(netip.MustParseAddr("192.0.2.20")) != "" {
				t.Fatal("already near before ProveNear")
			}
			if !d.ProveNear(t.Context(), netip.MustParseAddr("192.0.2.20"), []*enrichv1.Service{service}) {
				t.Fatalf("ProveNear returned false for near %s", name)
			}
			if d.Near(netip.MustParseAddr("192.0.2.20")) == "" {
				t.Fatalf("Near still empty after ProveNear for %s", name)
			}
			// Verify 20 closed-port connections bypass the 10/s routed bucket.
			start := time.Now()
			var wg sync.WaitGroup
			for i := range 20 {
				wg.Go(func() {
					_, _ = d.TCP(t.Context(), netip.AddrPortFrom(netip.MustParseAddr("192.0.2.20"), uint16(600+i)))
				})
			}
			wg.Wait()
			if took := time.Since(start); took >= 1500*time.Millisecond {
				t.Errorf("20 connections took %v after ProveNear, still throttled by routed limit", took)
			}
		})
	}

	// 2. Negative cases on the near host itself: missing proof prerequisites must stay far.
	for name, tc := range map[string]struct {
		controls   []*enrichv1.Control
		exclusions []string
		service    *enrichv1.Service
	}{
		"not compared":            {nearControls, nil, svc(80, "http", false)},
		"wordless service":        {nearControls, nil, &enrichv1.Service{Transport: enrichv1.Transport_TRANSPORT_TCP, Port: 80, Compared: true}},
		"unfinished service":      {nearControls, nil, &enrichv1.Service{Transport: enrichv1.Transport_TRANSPORT_TCP, Port: 80, Protocol: "http", Compared: true, Unfinished: true}},
		"no controls":             {nil, nil, svc(80, "http", true)},
		"only one control":        {nearControls[:1], nil, svc(80, "http", true)},
		"nobody-can-have control": {[]*enrichv1.Control{ctl("192.0.2.0", true), ctl("192.0.2.200", false)}, nil, svc(80, "http", true)},
		"SMTP port 25":            {nearControls, nil, svc(25, "smtp", true)},
		"Squid port 3128":         {nearControls, nil, svc(3128, "http", true)},
		"UDP service":             {nearControls, nil, &enrichv1.Service{Transport: enrichv1.Transport_TRANSPORT_UDP, Port: 53, Protocol: "dns", Compared: true}},
		"excluded control":        {nearControls, []string{"192.0.2.200/32"}, svc(80, "http", true)},
	} {
		t.Run("refuse/"+name, func(t *testing.T) {
			d := dialer(t, Config{Nets: elsewhere}, makeJob("192.0.2.20", tc.controls, tc.exclusions...))
			if d.ProveNear(t.Context(), netip.MustParseAddr("192.0.2.20"), []*enrichv1.Service{tc.service}) {
				t.Errorf("%s: ProveNear returned true, want false", name)
			}
			if why := d.Near(netip.MustParseAddr("192.0.2.20")); why != "" {
				t.Errorf("%s: marked near (%q)", name, why)
			}
		})
	}

	// 3. Far host behind a normal router: TTL expires before reaching the host -> stays far.
	t.Run("far/normal router", func(t *testing.T) {
		d := dialer(t, Config{Nets: elsewhere}, makeJob("198.51.100.20", farControls))
		if d.ProveNear(t.Context(), netip.MustParseAddr("198.51.100.20"), []*enrichv1.Service{svc(80, "http", true)}) {
			t.Error("far host behind router was marked near")
		}
		if why := d.Near(netip.MustParseAddr("198.51.100.20")); why != "" {
			t.Errorf("far host marked near (%q)", why)
		}
	})

	// 4. Adversarial middleboxes on the router (within NearHops=1): even if a caller passed Compared=true,
	// controls answer at the router too so ProveNear refuses to mark the far host near.
	router.Run(t, "nft", "add table ip nat; add chain ip nat pre { type nat hook prerouting priority -100; }")
	for _, adv := range []struct {
		name    string
		rule    string
		service *enrichv1.Service
	}{
		{"transparent proxy", "add rule ip nat pre ip daddr 198.51.100.0/24 tcp dport 80 redirect to :3128", svc(80, "http", true)},
		{"captive portal", "add rule ip nat pre ip daddr 198.51.100.0/24 tcp dport 80 redirect to :8088", svc(80, "http", true)},
		{"router answering DNS for others", "add rule ip nat pre ip daddr 198.51.100.0/24 tcp dport 53 redirect to :53", svc(53, "dns", true)},
	} {
		t.Run("adversarial/"+adv.name, func(t *testing.T) {
			router.Run(t, "nft", "flush chain ip nat pre")
			router.Run(t, "nft", adv.rule)
			d := dialer(t, Config{Nets: elsewhere}, makeJob("198.51.100.20", farControls))
			if d.ProveNear(t.Context(), netip.MustParseAddr("198.51.100.20"), []*enrichv1.Service{adv.service}) {
				t.Errorf("%s: far host was falsely marked near!", adv.name)
			}
			if why := d.Near(netip.MustParseAddr("198.51.100.20")); why != "" {
				t.Errorf("%s: marked near (%q)", adv.name, why)
			}
		})
	}

	// 5. Router answers target on :80 and rejects controls with TCP RST (ErrClosed) -> still stays far.
	t.Run("adversarial/router resets controls", func(t *testing.T) {
		router.Run(t, "nft", "flush chain ip nat pre")
		router.Run(t, "nft", "add rule ip nat pre ip daddr 198.51.100.20 tcp dport 80 redirect to :8088")
		router.Run(t, "nft", `add table ip fw; add chain ip fw pre { type filter hook prerouting priority 0; };
			add rule ip fw pre ip daddr { 198.51.100.200, 198.51.100.201 } tcp dport 80 reject with tcp reset`)
		d := dialer(t, Config{Nets: elsewhere}, makeJob("198.51.100.20", farControls))
		if d.ProveNear(t.Context(), netip.MustParseAddr("198.51.100.20"), []*enrichv1.Service{svc(80, "http", true)}) {
			t.Error("router resetting controls was falsely marked near")
		}
	})
}
