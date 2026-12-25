//go:build vm

package dial

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/netnstest"
	"github.com/melonsmasher/panoptes/internal/vmtest"
)

// Somebody on the network claims to have an address that's a stranger's on the internet. Whatever they
// do, nothing that the worker sends gets to the stranger, not even with a router that would pass it on,
// while the devices that really are on the network are scanned. It needs a VM, because it takes a kernel that
// forwards IPv6.
func TestVMNothingGetsToAStranger(t *testing.T) {
	vmtest.RequireGuest(t)
	for name, tt := range map[string]struct {
		container bool // the worker is one hop away from the host's networks
		hops      int
		reaches   bool // the devices on the network
	}{
		"on the host":                           {false, 1, true},
		"in a container":                        {true, 2, true},
		"in a container that nobody told of it": {true, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			const device, claimed = "2001:db8:1::10", "2001:db8:bad::7"
			worker, wire, dev, router, stranger := netnstest.New(t), netnstest.New(t), netnstest.New(t), netnstest.New(t), netnstest.New(t)
			host := worker
			if tt.container {
				host = netnstest.New(t)
				netnstest.Join(t, worker, "eth0", host, "docker0")
				worker.AddAddr(t, "eth0", "2001:db8:2::2/64")
				host.AddAddr(t, "docker0", "2001:db8:2::1/64")
				forward(t, host)
				worker.Run(t, "ip", "-6", "route", "add", "default", "via", "2001:db8:2::1")
			}
			// Everybody on the network is on one switch.
			wire.Run(t, "ip", "link", "add", "br0", "type", "bridge", "mcast_snooping", "0")
			wire.Run(t, "ip", "link", "set", "br0", "up")
			for ns, port := range map[*netnstest.NS]string{host: "host0", dev: "dev0", router: "router0"} {
				netnstest.Join(t, ns, "lan0", wire, port)
				wire.Run(t, "ip", "link", "set", port, "master", "br0")
			}
			host.AddAddr(t, "lan0", "2001:db8:1::1/64")
			dev.AddAddr(t, "lan0", device+"/64")
			router.AddAddr(t, "lan0", "2001:db8:1::ff/64")
			netnstest.Join(t, router, "wan0", stranger, "net0")
			router.AddAddr(t, "wan0", "2001:db8:bad::1/64")
			stranger.AddAddr(t, "net0", claimed+"/64")
			forward(t, router)
			for ns, via := range map[*netnstest.NS]string{host: "2001:db8:1::ff", dev: "2001:db8:1::ff", stranger: "2001:db8:bad::1"} {
				ns.Run(t, "ip", "-6", "route", "add", "default", "via", via)
			}
			if tt.container { // the way back, instead of the translation that Docker does
				for _, ns := range []*netnstest.NS{dev, router} {
					ns.Run(t, "ip", "-6", "route", "add", "2001:db8:2::/64", "via", "2001:db8:1::1")
				}
			}
			// Whatever leaves the router on its other side, apart from finding out who's there.
			router.Run(t, "nft", "add table ip6 count; add chain ip6 count out { type filter hook postrouting priority 0; }; "+
				`add rule ip6 count out oifname "wan0" icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, mld-listener-report, mld2-listener-report } accept; `+
				`add rule ip6 count out oifname "wan0" ip6 saddr 2001:db8:bad::1 accept; add rule ip6 count out oifname "wan0" counter`)
			left := func() string {
				t.Helper()
				_, rest, _ := strings.Cut(router.Run(t, "nft", "list", "chain", "ip6", "count", "out"), "counter packets ")
				n, _, _ := strings.Cut(rest, " ")
				return n
			}
			time.Sleep(3 * time.Second) // until the kernels have made sure that nobody else has their addresses
			web := func(ns *netnstest.NS, address string) {
				srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.RedirectHandler("http://["+claimed+"]/", http.StatusFound)}
				var l net.Listener
				ns.Do(t, func() {
					var err error
					if l, err = new(net.ListenConfig).Listen(t.Context(), "tcp", address); err != nil {
						t.Fatal(err)
					}
				})
				t.Cleanup(func() { _ = srv.Close() })
				go func() { _ = srv.Serve(l) }()
			}
			web(dev, "["+device+"]:80")
			web(stranger, "["+claimed+"]:80")

			j := job()
			j.NearTargets = []*enrichv1.Target{{Ip: netip.MustParseAddr(device).AsSlice(), Generation: 1}, {Ip: netip.MustParseAddr(claimed).AsSlice(), Generation: 1}}
			d := dialer(t, Config{NearHops: tt.hops}, j)
			// Sockets belong to the namespace that they're opened in.
			in := func(f func()) { worker.Do(t, f) }
			tcp := func(address string) (conn net.Conn, err error) {
				in(func() { conn, err = d.TCP(t.Context(), netip.MustParseAddrPort(address)) })
				return conn, err
			}

			conn, err := tcp("[" + device + "]:80")
			if want := map[bool]error{false: ErrTooFar}[tt.reaches]; !errors.Is(err, want) {
				t.Errorf("a device on the network: %v, want %v", err, want)
			}
			if err == nil {
				_, _ = io.WriteString(conn, "GET / HTTP/1.0\r\n\r\n")
				if b, _ := io.ReadAll(conn); !strings.Contains(string(b), claimed) {
					t.Errorf("it answered %q", b)
				}
				_ = conn.Close()
			}

			// Every way in which something could be sent to the one that's claimed.
			tooFar := func(what string) {
				t.Helper()
				if _, err := tcp("[" + claimed + "]:80"); !errors.Is(err, ErrTooFar) {
					t.Errorf("%s: TCP: %v, want ErrTooFar", what, err)
				}
				in(func() {
					if err := d.Route(t.Context(), netip.MustParseAddr(claimed)); !errors.Is(err, ErrTooFar) {
						t.Errorf("%s: looking for a route: %v, want ErrTooFar", what, err)
					}
					if _, err := d.DialContext(t.Context(), "tcp", "["+claimed+"]:80"); !errors.Is(err, ErrTooFar) { // as a redirect does
						t.Errorf("%s: for an HTTP client: %v, want ErrTooFar", what, err)
					}
					conn, err := d.UDP(t.Context(), netip.MustParseAddrPort("["+claimed+"]:161"))
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = conn.Close() }()
					_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
					_, _ = conn.Write([]byte("hi"))
					if _, err := conn.Read(make([]byte, 10)); !errors.Is(err, ErrTooFar) {
						t.Errorf("%s: UDP: %v, want ErrTooFar", what, err)
					}
				})
				if n := left(); n != "0" {
					t.Errorf("%s: %s packets have left for the stranger", what, n)
				}
			}
			tooFar("claimed")

			// The device announces the stranger's network as one that's right here, and takes the address. So
			// that's who gets connected to. Then it takes the network away again, in the middle of a connection.
			if tt.reaches {
				dev.AddAddr(t, "lan0", claimed+"/128")
				host.Run(t, "ip", "-6", "route", "add", "2001:db8:bad::/64", "dev", "lan0")
				time.Sleep(3 * time.Second)
				hear := make(chan net.Conn, 1)
				var l net.Listener
				dev.Do(t, func() {
					if l, err = new(net.ListenConfig).Listen(t.Context(), "tcp", "["+claimed+"]:81"); err != nil {
						t.Fatal(err)
					}
				})
				defer func() { _ = l.Close() }()
				go func() {
					if c, err := l.Accept(); err == nil {
						hear <- c
					}
				}()
				conn, err := tcp("[" + claimed + "]:81")
				if err != nil {
					t.Fatalf("with a network that somebody announces: %v", err)
				}
				defer func() { _ = (<-hear).Close() }()
				host.Run(t, "ip", "-6", "route", "del", "2001:db8:bad::/64", "dev", "lan0")
				for range 5 {
					_, _ = io.WriteString(conn, "hello")
					time.Sleep(200 * time.Millisecond)
				}
				_ = conn.Close()
				time.Sleep(time.Second) // what the kernel sends again by itself
				tooFar("once that network is gone")
			}

			// The router does pass on what may go there. So the above would have been noticed.
			j = job(claimed)
			d = dialer(t, Config{NearHops: tt.hops}, j)
			if conn, err := tcp("[" + claimed + "]:80"); err != nil {
				t.Errorf("a target that may be anywhere: %v", err)
			} else {
				_ = conn.Close()
			}
			if left() == "0" {
				t.Error("nothing gets past the router, whatever it is, so this test shows nothing")
			}
		})
	}
}

// forward has a namespace pass on what isn't for it.
func forward(t *testing.T, ns *netnstest.NS) {
	t.Helper()
	ns.Do(t, func() {
		if err := os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("1"), 0o600); err != nil {
			t.Fatal(err)
		}
	})
}
