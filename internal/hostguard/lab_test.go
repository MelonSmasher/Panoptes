//go:build netns || vm

package hostguard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
	"github.com/melonsmasher/panoptes/internal/netnstest"
)

func mustNFT(t *testing.T, args ...string) string {
	t.Helper()
	out, err := nft(t.Context(), "", args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// cleanUp runs a command when the test is over, whether or not there's still anything for
// it to do.
func cleanUp(t *testing.T, name string, args ...string) {
	t.Helper()
	t.Cleanup(func() { _ = exec.CommandContext(context.Background(), name, args...).Run() })
}

// startGuard runs a guard for the rest of the test, or until stop is called. stop
// returns what Run returned.
func startGuard(t *testing.T, g *Guard) (stop func() error) {
	t.Helper()
	ready := make(chan struct{})
	g.StatusDir = t.TempDir()
	g.Log = slog.New(slog.NewTextHandler(t.Output(), nil))
	g.Ready = func() { close(ready) }
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	var err error
	go func() {
		defer close(done)
		err = g.Run(ctx)
	}()
	stop = func() error {
		cancel()
		<-done
		return err
	}
	t.Cleanup(func() { _ = stop() })
	select {
	case <-ready:
	case <-done:
		t.Fatalf("the guard stopped before it was ready: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("the guard isn't ready after 20 seconds")
	}
	return stop
}

// eventually waits for something the guard should do well before its timer runs out.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	within(t, status.Interval/2, what, ok)
}

func within(t *testing.T, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The lab is an eye host with everything the rules tell apart around it. The test's own
// namespace is the host, and each neighbor has a namespace:
//
//	lan     the management LAN, and the router to the rest of the network
//	dev10   a device on vlan10, which the worker may use
//	dev20   a device on vlan20, which it may not
//	other   a container on some other Docker network
//	worker  the worker container
//
// The host routes between all of them, as a host with Docker does.
type lab struct {
	host, lan, dev10, dev20, other, worker *netnstest.NS
	// received counts the datagrams that arrived at each address and port.
	received sync.Map // netip.AddrPort to *atomic.Int64
}

// place is a station of the lab under one name, with its IPv4 and its IPv6 address.
type place struct{ v4, v6 string }

var (
	hostMgmt   = place{"192.0.2.10", "2001:db8:2::10"}
	hostVLAN10 = place{"198.51.100.1", "2001:db8:10::1"}
	hostBridge = place{"198.51.100.193", "2001:db8:40::1"}

	atLAN    = place{"192.0.2.1", "2001:db8:2::1"}
	atDev10  = place{"198.51.100.10", "2001:db8:10::10"}
	atDev20  = place{"198.51.100.74", "2001:db8:20::10"}
	atOther  = place{"198.51.100.138", "2001:db8:30::10"}
	atWorker = place{"198.51.100.202", "2001:db8:40::10"}

	// Behind the router: the central server, its database server, and a device.
	atCentral  = place{"203.0.113.5", "2001:db8:5::5"}
	atDatabase = place{"203.0.113.6", "2001:db8:5::6"}
	atRemote   = place{"203.0.113.7", "2001:db8:5::7"}
)

const (
	ssh    = 22
	dns    = 53
	nats   = 4222
	agent  = 8444
	silent = 9 // nothing listens here
	// sink counts datagrams and never answers. An answer could be the first packet of a
	// connection that the kernel tracks, and make the host the one who opened it.
	sink = 99
	// database is a port that only exists on the host in the tests with published ports.
	database = 5432
)

func (p place) addrs() []netip.Addr {
	return []netip.Addr{netip.MustParseAddr(p.v4), netip.MustParseAddr(p.v6)}
}

func newLab(t *testing.T) *lab {
	t.Helper()
	l := newWiredLab(t)
	l.other = l.attach(t, "docker0", place{"198.51.100.129/26", "2001:db8:30::1/64"}, atOther)
	l.worker = l.attach(t, "panoptes-worker", place{hostBridge.v4 + "/26", hostBridge.v6 + "/64"}, atWorker)
	l.serve(t, l.host, hostBridge, ssh, sink)
	return l
}

// newWiredLab is the lab without its containers.
func newWiredLab(t *testing.T) *lab {
	t.Helper()
	l := &lab{host: netnstest.Current(t)}
	// The namespace, or the VM, is the test's own. The next test may share it.
	cleanUp(t, "nft", "flush", "ruleset")
	l.host.Run(t, "ip", "link", "set", "lo", "up")
	l.lan = l.attach(t, "eno1", place{hostMgmt.v4 + "/24", hostMgmt.v6 + "/64"}, atLAN)
	l.dev10 = l.attach(t, "vlan10", place{hostVLAN10.v4 + "/26", hostVLAN10.v6 + "/64"}, atDev10)
	l.dev20 = l.attach(t, "vlan20", place{"198.51.100.65/26", "2001:db8:20::1/64"}, atDev20)
	for _, p := range []place{atCentral, atDatabase, atRemote} {
		l.lan.AddAddr(t, "lo", p.v4+"/32")
		l.lan.AddAddr(t, "lo", p.v6+"/128")
		l.serve(t, l.lan, p, ssh, dns, nats, agent, sink)
	}
	l.host.Run(t, "ip", "route", "add", "203.0.113.0/24", "via", atLAN.v4)
	l.host.Run(t, "ip", "-6", "route", "add", "2001:db8:5::/64", "via", atLAN.v6)
	for _, p := range []place{hostMgmt, hostVLAN10} {
		l.serve(t, l.host, p, ssh, dns, nats, sink)
	}
	return l
}

// attach adds a neighbor on an interface of the host: a namespace with an address in the
// same subnet, that uses the host as its router. gateway is the host's address on the
// interface, with the length of the prefix.
func (l *lab) attach(t *testing.T, iface string, gateway, at place) *netnstest.NS {
	t.Helper()
	ns := netnstest.New(t)
	netnstest.Join(t, l.host, iface, ns, "eth0")
	cleanUp(t, "ip", "link", "del", iface)
	for _, a := range []struct{ gateway, at, family string }{{gateway.v4, at.v4, "-4"}, {gateway.v6, at.v6, "-6"}} {
		l.host.AddAddr(t, iface, a.gateway)
		via, bits, _ := strings.Cut(a.gateway, "/")
		ns.AddAddr(t, "eth0", a.at+"/"+bits)
		ns.Run(t, "ip", a.family, "route", "add", "default", "via", via)
	}
	l.serve(t, ns, at, ssh, dns, nats, agent, sink)
	return ns
}

// theLabsHost is the configuration for the lab.
func theLabsHost() rules.Host {
	both := func(p place, port uint16) (out []netip.AddrPort) {
		for _, a := range p.addrs() {
			out = append(out, netip.AddrPortFrom(a, port))
		}
		return out
	}
	return rules.Host{
		Management: []string{"eno1"},
		VLANs:      []string{"vlan10", "vlan20"},
		Worker: &rules.Worker{
			Bridge:    "panoptes-worker",
			NATS:      both(atCentral, nats),
			Agent:     both(atCentral, agent),
			Resolvers: atLAN.addrs(),
			Central:   atDatabase.addrs(),
			VLANs:     []string{"vlan10"},
			Routed: []rules.Route{
				{To: netip.MustParsePrefix("203.0.113.0/24"), Interface: "eno1"},
				{To: netip.MustParsePrefix("2001:db8:5::/64"), Interface: "eno1"},
			},
		},
	}
}

func tableFor(t *testing.T, h rules.Host) Table {
	t.Helper()
	text, err := rules.Table(h)
	if err != nil {
		t.Fatal(err)
	}
	return Table{Name: rules.TableName, Text: text}
}

// serve answers on the ports of a place, over TCP and UDP, with whatever it receives. Only
// the port sink stays quiet.
func (l *lab) serve(t *testing.T, ns *netnstest.NS, p place, ports ...uint16) {
	t.Helper()
	for _, a := range p.addrs() {
		for _, port := range ports {
			at := netip.AddrPortFrom(a, port)
			var tcp net.Listener
			var udp net.PacketConn
			var err1, err2 error
			ns.Do(t, func() {
				tcp, err1 = new(net.ListenConfig).Listen(t.Context(), "tcp", at.String())
				udp, err2 = new(net.ListenConfig).ListenPacket(t.Context(), "udp", at.String())
			})
			if err := errors.Join(err1, err2); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = tcp.Close(), udp.Close() })
			go func() {
				for {
					conn, err := tcp.Accept()
					if err != nil {
						return
					}
					go func() {
						_, _ = io.Copy(conn, conn)
						_ = conn.Close()
					}()
				}
			}()
			count := new(atomic.Int64)
			l.received.Store(at, count)
			go func() {
				b := make([]byte, 1500)
				for {
					n, from, err := udp.ReadFrom(b)
					if errors.Is(err, net.ErrClosed) {
						return
					} else if err != nil {
						continue // an ICMP error about an earlier answer
					}
					count.Add(1)
					if port != sink {
						_, _ = udp.WriteTo(b[:n], from)
					}
				}
			}()
		}
	}
}

// arrived returns how many datagrams have reached the sink at an address.
func (l *lab) arrived(t *testing.T, a netip.Addr) int64 {
	t.Helper()
	count, ok := l.received.Load(netip.AddrPortFrom(a, sink))
	if !ok {
		t.Fatalf("there's no sink at %s", a)
	}
	return count.(*atomic.Int64).Load()
}

// dial connects from a namespace and returns the connection only if an answer came back.
func dial(t *testing.T, from *netnstest.NS, proto string, to netip.AddrPort, wait time.Duration) (net.Conn, error) {
	t.Helper()
	var conn net.Conn
	var err error
	from.Do(t, func() { conn, err = (&net.Dialer{Timeout: wait}).DialContext(t.Context(), proto, to.String()) })
	if err != nil {
		return nil, err
	}
	if err := echo(conn, wait); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// echo sends something on a connection to one of the lab's servers and waits for it to
// come back.
func echo(conn net.Conn, wait time.Duration) error {
	if err := conn.SetDeadline(time.Now().Add(wait)); err != nil {
		return err
	}
	if _, err := conn.Write([]byte("hello")); err != nil {
		return err
	}
	b := make([]byte, 5)
	_, err := io.ReadFull(conn, b)
	return err
}

// ping sends one ICMP echo from a namespace and waits for the answer.
func ping(t *testing.T, from *netnstest.NS, to netip.Addr, wait time.Duration) error {
	t.Helper()
	network, local, proto := "ip4:icmp", "0.0.0.0", 1
	var request, reply icmp.Type = ipv4.ICMPTypeEcho, ipv4.ICMPTypeEchoReply
	if to.Is6() {
		network, local, proto = "ip6:ipv6-icmp", "::", 58
		request, reply = ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply
	}
	var conn *icmp.PacketConn
	var err error
	from.Do(t, func() { conn, err = icmp.ListenPacket(network, local) })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	b, err := (&icmp.Message{Type: request, Body: &icmp.Echo{ID: 7, Seq: 1}}).Marshal(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.WriteTo(b, &net.IPAddr{IP: to.AsSlice()}); err != nil {
		return err
	}
	if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		return err
	}
	for b := make([]byte, 1500); ; {
		n, peer, err := conn.ReadFrom(b)
		if err != nil {
			return err
		}
		m, err := icmp.ParseMessage(proto, b[:n])
		if err == nil && m.Type == reply && peer.String() == to.String() {
			return nil
		}
	}
}

// flow is one attempt in the lab, and whether the table should let it through. Without
// the table, every one of them has to work.
type flow struct {
	name  string
	from  *netnstest.NS
	proto string // tcp, udp or ping
	to    place
	port  uint16
	ok    bool
}

// forwarded reports whether the flow passes through the host, rather than starting or
// ending there.
func (l *lab) forwarded(f flow) bool {
	if f.from == l.host {
		return false
	}
	local := f.to == hostMgmt || f.to == hostVLAN10 || f.to == hostBridge
	// Nothing on the host itself listens on these two. They're published from a container.
	return !local || f.port == agent || f.port == database
}

const (
	patience   = 5 * time.Second        // for what should work
	impatience = 700 * time.Millisecond // for what shouldn't
)

// try attempts the flows, over the families given, and reports each one whose result
// isn't want(flow).
func (l *lab) try(t *testing.T, families []string, flows []flow, want func(flow) bool) {
	t.Helper()
	var wg sync.WaitGroup
	for _, f := range flows {
		for i, a := range f.to.addrs() {
			family := []string{"ipv4", "ipv6"}[i]
			if l.forwarded(f) && !strings.Contains(strings.Join(families, " "), family) {
				continue
			}
			wg.Go(func() {
				ok := want(f)
				wait := impatience
				if ok {
					wait = patience
				}
				var err error
				if f.proto == "ping" {
					err = ping(t, f.from, a, wait)
				} else {
					var conn net.Conn
					if conn, err = dial(t, f.from, f.proto, netip.AddrPortFrom(a, f.port), wait); err == nil {
						_ = conn.Close()
					}
				}
				if (err == nil) != ok {
					result := "went through"
					if err != nil {
						result = "failed: " + err.Error()
					}
					t.Errorf("%s, %s port %d over %s: %s", f.name, f.proto, f.port, family, result)
				}
			})
		}
	}
	wg.Wait()
}

// oneWay sends single datagrams along the same ways, to a port that never answers. For try, it takes an answer
// too, so it can't tell a packet that was dropped from one whose answer was.
func (l *lab) oneWay(t *testing.T, families []string, flows []flow, want func(flow) bool) {
	t.Helper()
	to := map[netip.Addr][]flow{}
	for _, f := range flows {
		if f.proto != "udp" || f.port != ssh { // one is enough for each way
			continue
		}
		for i, a := range f.to.addrs() {
			if !l.forwarded(f) || slices.Contains(families, []string{"ipv4", "ipv6"}[i]) {
				to[a] = append(to[a], f)
			}
		}
	}
	var wg sync.WaitGroup
	for a, all := range to {
		wg.Go(func() {
			for _, f := range all { // one after the other, because they're counted together
				before := l.arrived(t, a)
				var conn net.Conn
				var err error
				f.from.Do(t, func() {
					conn, err = new(net.Dialer).DialContext(t.Context(), "udp", netip.AddrPortFrom(a, sink).String())
				})
				if err != nil {
					t.Errorf("%s: %v", f.name, err)
					continue
				}
				ok, wait := want(f), impatience/2
				if ok {
					wait = patience
				}
				got := false
				for deadline := time.Now().Add(wait); !got && time.Now().Before(deadline); got = l.arrived(t, a) > before {
					_, _ = conn.Write([]byte("anybody there?")) // it can fail when nothing gets there
					time.Sleep(20 * time.Millisecond)
				}
				_ = conn.Close()
				if got != ok {
					t.Errorf("%s, a single packet to %s arrived: %v, want %v", f.name, a, got, ok)
				}
			}
		})
	}
	wg.Wait()
}

func always(flow) bool         { return true }
func withTheTable(f flow) bool { return f.ok }

// onBoth makes a flow over TCP and the same one over UDP.
func onBoth(f flow, ok bool) []flow {
	tcp, udp := f, f
	tcp.proto, udp.proto = "tcp", "udp"
	tcp.ok, udp.ok = ok, ok
	return []flow{tcp, udp}
}

// flows are the attempts for theLabsHost.
func (l *lab) flows() []flow {
	var all []flow
	add := func(name string, from *netnstest.NS, to place, port uint16, ok bool) {
		all = append(all, onBoth(flow{name: name, from: from, to: to, port: port}, ok)...)
	}
	const no, yes = false, true

	add("from a VLAN to another", l.dev10, atDev20, ssh, no)
	add("from a VLAN to the management LAN", l.dev10, atLAN, ssh, no)
	add("from a VLAN to beyond the router", l.dev10, atRemote, ssh, no)
	add("from a VLAN to a container", l.dev10, atOther, ssh, no)
	add("from a VLAN to the worker", l.dev10, atWorker, ssh, no)
	add("from a VLAN to the host's address on it", l.dev10, hostVLAN10, ssh, no)
	add("from a VLAN to the host's management address", l.dev10, hostMgmt, ssh, no)
	add("from a closed VLAN to the worker", l.dev20, atWorker, ssh, no)

	add("from the management LAN to a VLAN", l.lan, atDev10, ssh, no)
	add("from the management LAN to another VLAN", l.lan, atDev20, ssh, no)
	add("from the management LAN to the host", l.lan, hostMgmt, ssh, yes)
	add("from the management LAN to a container", l.lan, atOther, ssh, yes)

	add("from a container to a VLAN", l.other, atDev10, ssh, no)
	add("from a container to another VLAN", l.other, atDev20, ssh, no)
	add("from a container to the management LAN", l.other, atLAN, ssh, yes)
	add("from a container to the host", l.other, hostMgmt, ssh, yes)

	add("from the host to a VLAN", l.host, atDev10, ssh, yes)
	add("from the host to another VLAN", l.host, atDev20, ssh, yes)
	add("from the host to the management LAN", l.host, atLAN, ssh, yes)

	add("from the worker to its VLAN", l.worker, atDev10, ssh, yes)
	add("from the worker to a closed VLAN", l.worker, atDev20, ssh, no)
	add("from the worker to its routed range", l.worker, atRemote, ssh, yes)
	add("from the worker to a range that isn't listed", l.worker, atLAN, ssh, no)
	add("from the worker to the resolver", l.worker, atLAN, dns, yes)
	add("from the worker to another DNS server", l.worker, atDatabase, dns, no)
	add("from the worker to the central server's SSH", l.worker, atCentral, ssh, no)
	add("from the worker to the database server", l.worker, atDatabase, ssh, no)
	add("from the worker to a NATS port elsewhere", l.worker, atOther, nats, no)
	add("from the worker to another container", l.worker, atOther, ssh, no)
	add("from the worker to the host's management address", l.worker, hostMgmt, ssh, no)
	add("from the worker to the host's VLAN address", l.worker, hostVLAN10, ssh, no)
	add("from the worker to its own gateway", l.worker, hostBridge, ssh, no)

	return append(all,
		flow{"from the worker to NATS", l.worker, "tcp", atCentral, nats, yes},
		flow{"from the worker to NATS", l.worker, "udp", atCentral, nats, no},
		flow{"from the worker to the agent endpoint", l.worker, "tcp", atCentral, agent, yes},
		flow{"from the worker to the agent endpoint", l.worker, "udp", atCentral, agent, no},
		flow{"from a VLAN to the host", l.dev10, "ping", hostVLAN10, 0, no},
		flow{"from the worker to the host", l.worker, "ping", hostBridge, 0, no},
		flow{"from the management LAN to the host", l.lan, "ping", hostMgmt, 0, yes},
		flow{"from the host to a VLAN", l.host, "ping", atDev10, 0, yes},
		flow{"from the worker to its VLAN", l.worker, "ping", atDev10, 0, yes},
	)
}

// enforcement checks the rules against the lab. Where the test can't turn on forwarding
// for a family, it leaves out what would be forwarded, unless everything is needed.
func enforcement(t *testing.T, everything bool) {
	l := newLab(t)
	families := l.forwarding(t, everything)

	flows := l.flows()
	l.try(t, families, flows, always)
	l.oneWay(t, families, flows, always)
	if t.Failed() {
		t.Fatal("the lab doesn't work without the table, so it can't say anything about the table")
	}
	theirs := l.openConnections(t, families)

	table := tableFor(t, theLabsHost())
	if err := table.swap(t.Context()); err != nil {
		t.Fatal(err)
	}
	l.try(t, families, flows, withTheTable)
	l.oneWay(t, families, flows, withTheTable)
	theirs.check(t)
	l.closedPort(t, families)

	// The same connections again after the table has been replaced, both ways.
	for _, reload := range []func(context.Context) error{table.swap, table.replace} {
		if err := reload(t.Context()); err != nil {
			t.Fatal(err)
		}
		theirs.check(t)
	}

	// Without a worker, the host has other rules, which keep its VLANs apart just the same. What was the
	// worker's container is one like any other then.
	alone := theLabsHost()
	alone.Worker = nil
	if err := tableFor(t, alone).swap(t.Context()); err != nil {
		t.Fatal(err)
	}
	flows = slices.DeleteFunc(flows, func(f flow) bool { return f.from == l.worker || f.to == atWorker })
	for _, vlan := range []place{atDev10, atDev20} {
		flows = append(flows, onBoth(flow{name: "from a container to a VLAN, without a worker", from: l.worker, to: vlan, port: ssh}, false)...)
	}
	flows = append(flows, onBoth(flow{name: "from a VLAN to a container, without a worker", from: l.dev10, to: atWorker, port: ssh}, false)...)
	l.try(t, families, flows, withTheTable)
	l.oneWay(t, families, flows, withTheTable)
}

// forwarding turns on routing in the host and returns the families it works for. In a
// test container /proc/sys is read-only. There a new namespace copies the IPv4 setting
// from the machine, which has it on because it runs Docker, but not the IPv6 one.
func (l *lab) forwarding(t *testing.T, everything bool) []string {
	t.Helper()
	var families []string
	for _, f := range []struct{ name, path string }{
		{"ipv4", "/proc/sys/net/ipv4/ip_forward"},
		{"ipv6", "/proc/sys/net/ipv6/conf/all/forwarding"},
	} {
		wErr := os.WriteFile(f.path, []byte("1"), 0o600)
		b, err := os.ReadFile(f.path)
		switch {
		case err == nil && strings.TrimSpace(string(b)) == "1":
			families = append(families, f.name)
		case everything:
			t.Fatalf("can't forward %s: %v", f.name, errors.Join(wErr, err))
		default:
			t.Logf("can't forward %s here, so that's left to the VM tests: %v", f.name, errors.Join(wErr, err))
		}
	}
	return families
}

// openConnections are TCP connections from before the table was there.
type openConnections []openConnection

type openConnection struct {
	name string
	conn net.Conn
	ok   bool // whether it should still work
}

func (l *lab) openConnections(t *testing.T, families []string) openConnections {
	t.Helper()
	var open openConnections
	for _, f := range []flow{
		{name: "from the management LAN to the host", from: l.lan, to: hostMgmt, ok: true},
		{name: "from the host to a VLAN", from: l.host, to: atDev10, ok: true},
		{name: "from the worker to its VLAN", from: l.worker, to: atDev10, ok: true},
		{name: "from a VLAN to the host", from: l.dev10, to: hostVLAN10},
		{name: "from a VLAN to a container", from: l.dev10, to: atOther},
		{name: "from the management LAN to a VLAN", from: l.lan, to: atDev10},
	} {
		for i, a := range f.to.addrs() {
			family := []string{"ipv4", "ipv6"}[i]
			if l.forwarded(f) && !strings.Contains(strings.Join(families, " "), family) {
				continue
			}
			conn, err := dial(t, f.from, "tcp", netip.AddrPortFrom(a, ssh), patience)
			if err != nil {
				t.Fatalf("%s over %s: %v", f.name, family, err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			open = append(open, openConnection{f.name + " over " + family, conn, f.ok})
		}
	}
	return open
}

func (o openConnections) check(t *testing.T) {
	t.Helper()
	for _, c := range o {
		wait := impatience
		if c.ok {
			wait = patience
		}
		if err := echo(c.conn, wait); (err == nil) != c.ok {
			t.Errorf("the connection %s, opened before the table was there: %v", c.name, err)
		}
	}
}

// closedPort: the error a device sends about a closed port reaches the worker and the
// host, so neither waits for an answer that never comes.
func (l *lab) closedPort(t *testing.T, families []string) {
	t.Helper()
	for i, a := range atDev10.addrs() {
		for name, from := range map[string]*netnstest.NS{"worker": l.worker, "host": l.host} {
			if from == l.worker && i >= len(families) {
				continue
			}
			_, err := dial(t, from, "udp", netip.AddrPortFrom(a, silent), patience)
			if err == nil || !strings.Contains(err.Error(), "refused") {
				t.Errorf("from the %s to a closed port at %s: %v, want it refused", name, a, err)
			}
		}
	}
}

// published is the other kind of installation: everything on this host. NATS is reached
// the way Docker's userland proxy does it, on the host itself. The agent endpoint is
// redirected to a container, and so is a database that someone published by mistake.
func published(t *testing.T, everything bool) {
	l := newLab(t)
	families := l.forwarding(t, everything)
	nat := fmt.Sprintf(`table inet lab_nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		ip daddr %[1]s tcp dport %[5]d dnat ip to %[3]s:%[5]d
		ip6 daddr %[2]s tcp dport %[5]d dnat ip6 to [%[4]s]:%[5]d
		ip daddr %[1]s tcp dport %[6]d dnat ip to %[3]s:22
		ip6 daddr %[2]s tcp dport %[6]d dnat ip6 to [%[4]s]:22
	}
}`, hostMgmt.v4, hostMgmt.v6, atOther.v4, atOther.v6, agent, database)
	if _, err := nft(t.Context(), nat, "-f", "-"); err != nil {
		t.Fatal(err)
	}

	h := theLabsHost()
	h.Worker.NATS, h.Worker.Agent, h.Worker.Central = nil, nil, nil
	for _, a := range hostMgmt.addrs() {
		h.Worker.NATS = append(h.Worker.NATS, netip.AddrPortFrom(a, nats))
		h.Worker.Agent = append(h.Worker.Agent, netip.AddrPortFrom(a, agent))
	}
	// The management subnet is collected too.
	h.Worker.Routed = []rules.Route{
		{To: netip.MustParsePrefix("192.0.2.0/24"), Interface: "eno1"},
		{To: netip.MustParsePrefix("2001:db8:2::/64"), Interface: "eno1"},
	}
	flows := []flow{
		{"from the worker to NATS on the host", l.worker, "tcp", hostMgmt, nats, true},
		{"from the worker to the published agent endpoint", l.worker, "tcp", hostMgmt, agent, true},
		{"from the worker to the container behind it", l.worker, "tcp", atOther, agent, false},
		{"from the worker to the host's SSH", l.worker, "tcp", hostMgmt, ssh, false},
		{"from the worker to the management subnet", l.worker, "tcp", atLAN, ssh, true},
		{"from a VLAN to the published agent endpoint", l.dev10, "tcp", hostMgmt, agent, false},
		{"from a VLAN to NATS on the host", l.dev10, "tcp", hostMgmt, nats, false},
		{"from the management LAN to the published agent endpoint", l.lan, "tcp", hostMgmt, agent, true},
		{"from the worker to the published database", l.worker, "tcp", hostMgmt, database, false},
		{"from a VLAN to the published database", l.dev10, "tcp", hostMgmt, database, false},
		{"from the management LAN to the published database", l.lan, "tcp", hostMgmt, database, true},
	}
	l.try(t, families, flows, always)
	if t.Failed() {
		t.Fatal("the lab doesn't work without the table, so it can't say anything about the table")
	}
	if err := tableFor(t, h).swap(t.Context()); err != nil {
		t.Fatal(err)
	}
	l.try(t, families, flows, withTheTable)
}
