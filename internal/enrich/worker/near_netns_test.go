//go:build netns

package worker

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
	"github.com/melonsmasher/panoptes/internal/netnstest"
)

// End-to-end proof of near and far through worker + scan + probe + dial:
//   - a near web-only or DNS-only host (without hostguard) is proven near after comparison against empty
//     controls, so subsequent scans/blocks bypass the routed limit;
//   - a transparent proxy, captive portal, router answering DNS for others, or normal far host behind a
//     router never proves near;
//   - a near web-only host with hostguard's directly attached networks is proven near from the very start.
func TestNetnsWorkerNearProofEndToEnd(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	near := netnstest.Current(t)
	wire := netnstest.New(t)
	nearWeb := netnstest.New(t)
	nearDNS := netnstest.New(t)
	router := netnstest.New(t)
	behind := netnstest.New(t)

	near.Run(t, "ip", "link", "set", "lo", "up")
	wire.Run(t, "ip", "link", "add", "br0", "type", "bridge", "mcast_snooping", "0")
	wire.Run(t, "ip", "link", "set", "br0", "up")
	for ns, port := range map[*netnstest.NS]string{near: "w0", nearWeb: "nw0", nearDNS: "nd0", router: "r0"} {
		netnstest.Join(t, ns, "eth0", wire, port)
		wire.Run(t, "ip", "link", "set", port, "master", "br0")
	}
	netnstest.Join(t, router, "lan1", behind, "eth0")

	near.AddAddr(t, "eth0", "192.0.2.3/24")
	nearWeb.AddAddr(t, "eth0", "192.0.2.20/24")
	nearDNS.AddAddr(t, "eth0", "192.0.2.21/24")
	router.AddAddr(t, "eth0", "192.0.2.1/24")
	router.AddAddr(t, "lan1", "198.51.100.1/24")
	behind.AddAddr(t, "eth0", "198.51.100.20/24")

	near.Run(t, "ip", "route", "add", "default", "via", "192.0.2.1")
	nearWeb.Run(t, "ip", "route", "add", "default", "via", "192.0.2.1")
	nearDNS.Run(t, "ip", "route", "add", "default", "via", "192.0.2.1")
	behind.Run(t, "ip", "route", "add", "default", "via", "198.51.100.1")

	if strings.TrimSpace(router.Run(t, "cat", "/proc/sys/net/ipv4/ip_forward")) != "1" {
		t.Skip("this host doesn't forward packets, so there's no router")
	}
	for ns, iface := range map[*netnstest.NS]string{near: "eth0", nearWeb: "eth0", nearDNS: "eth0", router: "eth0", behind: "eth0"} {
		eventually(t, "link up", func() bool { return strings.Contains(ns.Run(t, "ip", "-o", "link", "show", iface), "state UP") })
	}

	httpReply := func(statusLine, title string) func(net.Conn) {
		return func(c net.Conn) {
			_, _ = c.Read(make([]byte, 4096))
			body := "<html><head><title>" + title + "</title></head><body>ok</body></html>"
			_, _ = fmt.Fprintf(c, "HTTP/1.1 %s\r\nServer: lab\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", statusLine, len(body), body)
		}
	}
	listen(t, nearWeb, 80, httpReply("200 OK", "Near Web"))
	resolver(t, nearDNS, "unbound 1.19.0")
	listen(t, behind, 80, httpReply("200 OK", "Far Printer"))
	resolver(t, behind, "bind 9.18")
	listen(t, router, 3128, httpReply("504 Gateway Timeout", "Proxy Error"))
	listen(t, router, 8088, httpReply("302 Found", "Captive Portal"))
	resolver(t, router, "router-dns 1.0")
	router.Run(t, "nft", "add table ip nat; add chain ip nat pre { type nat hook prerouting priority -100; }")

	runWorker := func(t *testing.T, opts Options, guardStatus *status.Status) (*plant, *runner, func() *contract.Result) {
		t.Helper()
		p := newPlant(t, "home")
		a := &assignment{id: client.Identity{OrgID: "acme", WorkerID: "w1", AddressSpaceIDs: []string{"home"}, NATSURLs: []string{p.nats.URL()}}}
		opts.Log = slog.New(slog.DiscardHandler)
		r, err := newRunner(p.nats.Worker(t, "acme", "w1", []string{"home"}), a.get, opts)
		if err != nil {
			t.Fatal(err)
		}
		r.check, r.poll, r.pause, r.again = 20*time.Millisecond, 20*time.Millisecond, 20*time.Millisecond, 20*time.Millisecond
		r.limits.Set(dial.Moment()+24*time.Hour, map[string][]netip.Prefix{"home": nil})
		if guardStatus != nil {
			dir := t.TempDir()
			guardSays(t, dir, *guardStatus, 0)
			r.lookAtGuard(t.Context(), dir)
		} else {
			// Empty dir -> ErrMissing (no hostguard).
			r.lookAtGuard(t.Context(), t.TempDir())
		}
		next := p.results(t)
		start(t, r)
		return p, r, next
	}

	scanOnce := func(t *testing.T, p *plant, next func() *contract.Result, id, target string, ports []uint16, udp []enrichv1.UdpProbe, controls []*enrichv1.Control) {
		t.Helper()
		j := job(id, "home", target)
		j.Profile.TcpPorts = contract.Ports(ports...).Ranges()
		j.Profile.UdpProbes = udp
		j.Targets[0].Controls = controls
		if err := contract.CheckJob(j); err != nil {
			t.Fatal(err)
		}
		p.issue(t, j)
		for {
			if res := next(); res.GetOutcome() != 0 {
				return
			}
		}
	}

	nearCtl := []*enrichv1.Control{control("192.0.2.200", false), control("192.0.2.201", false)}
	farCtl := []*enrichv1.Control{control("198.51.100.200", false), control("198.51.100.201", false)}

	// 1. Without hostguard (simulating a worker whose nets don't cover 192.0.2.0/24 via NearHops=1 + empty guard Connected):
	// near web-only (80) and near DNS-only (53) prove near via comparison + ProveNear.
	t.Run("near web-only and DNS-only prove near after comparison", func(t *testing.T) {
		// Hostguard OK with empty Connected forces nets() == nil so only Proof 2 can prove near.
		p, r, next := runWorker(t, Options{NearHops: 1}, &status.Status{State: status.OK})
		checkNear := func(ip string) string {
			d, err := r.gate.For(t.Context(), job("chk", "home", ip))
			if err != nil {
				t.Fatal(err)
			}
			return d.Near(netip.MustParseAddr(ip))
		}
		if why := checkNear("192.0.2.20"); why != "" {
			t.Fatalf("web-only host unexpectedly near before scan: %q", why)
		}
		scanOnce(t, p, next, "1", "192.0.2.20", []uint16{80}, nil, nearCtl)
		if why := checkNear("192.0.2.20"); why == "" {
			t.Errorf("near web-only host did not prove near after compared scan")
		}
		if why := checkNear("192.0.2.21"); why != "" {
			t.Fatalf("DNS-only host unexpectedly near before scan: %q", why)
		}
		scanOnce(t, p, next, "2", "192.0.2.21", []uint16{53}, []enrichv1.UdpProbe{enrichv1.UdpProbe_UDP_PROBE_DNS}, nearCtl)
		if why := checkNear("192.0.2.21"); why == "" {
			t.Errorf("near DNS-only host did not prove near after compared scan")
		}
	})

	// 2. With hostguard Connected: near web-only host is near BEFORE any scan begins.
	t.Run("hostguard connected proves near before scan", func(t *testing.T) {
		_, r, _ := runWorker(t, Options{NearHops: 2}, &status.Status{
			State:     status.OK,
			Connected: []status.Network{{Network: netip.MustParsePrefix("192.0.2.0/24"), Interface: "eth0"}},
		})
		d, err := r.gate.For(t.Context(), job("chk", "home", "192.0.2.20", "198.51.100.20"))
		if err != nil {
			t.Fatal(err)
		}
		if why := d.Near(netip.MustParseAddr("192.0.2.20")); why == "" {
			t.Error("hostguard-connected web-only host was not near before scan")
		}
		if why := d.Near(netip.MustParseAddr("198.51.100.20")); why != "" {
			t.Errorf("routed host was falsely marked near: %q", why)
		}
	})

	// 3. Far host behind normal router, transparent proxy, captive portal, and stand-in DNS router: ALL stay far.
	for _, tc := range []struct {
		name  string
		rule  string
		ports []uint16
		udp   []enrichv1.UdpProbe
	}{
		{"normal router", "", []uint16{80}, nil},
		{"transparent HTTP proxy", "add rule ip nat pre ip daddr != 198.51.100.20 tcp dport 80 redirect to :3128", []uint16{80}, nil},
		{"captive portal", "add rule ip nat pre ip daddr 198.51.100.0/24 tcp dport 80 redirect to :8088", []uint16{80}, nil},
		{"router answering DNS for others", "add rule ip nat pre ip daddr 198.51.100.0/24 tcp dport 53 redirect to :53; add rule ip nat pre ip daddr 198.51.100.0/24 udp dport 53 redirect to :53", []uint16{53}, []enrichv1.UdpProbe{enrichv1.UdpProbe_UDP_PROBE_DNS}},
	} {
		t.Run("far/"+tc.name, func(t *testing.T) {
			router.Run(t, "nft", "flush chain ip nat pre")
			if tc.rule != "" {
				router.Run(t, "nft", tc.rule)
			}
			p, r, next := runWorker(t, Options{NearHops: 1}, &status.Status{State: status.OK})
			scanOnce(t, p, next, "1", "198.51.100.20", tc.ports, tc.udp, farCtl)
			d, err := r.gate.For(t.Context(), job("chk", "home", "198.51.100.20"))
			if err != nil {
				t.Fatal(err)
			}
			if why := d.Near(netip.MustParseAddr("198.51.100.20")); why != "" {
				t.Errorf("%s: far host was falsely marked near (%q)", tc.name, why)
			}
		})
	}
}
