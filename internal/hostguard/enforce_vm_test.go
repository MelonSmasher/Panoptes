//go:build vm

package hostguard

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/melonsmasher/panoptes/internal/hostguard/status"
	"github.com/melonsmasher/panoptes/internal/netnstest"
	"github.com/melonsmasher/panoptes/internal/vmtest"
)

func TestVMEnforcement(t *testing.T) {
	vmtest.RequireGuest(t)
	enforcement(t, true)
}

func TestVMEnforcementWithPublishedPorts(t *testing.T) {
	vmtest.RequireGuest(t)
	published(t, true)
}

// flood is traffic that the table blocks, sent as fast as it goes.
type flood struct {
	lab  *lab
	sent atomic.Int64
	to   []netip.Addr
}

func (l *lab) startFlood(t *testing.T) *flood {
	t.Helper()
	f := &flood{lab: l}
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	for _, s := range []struct {
		from *netnstest.NS
		to   place
	}{
		{l.dev10, hostVLAN10}, // from a VLAN to the host
		{l.dev10, atDev20},    // between VLANs
		{l.lan, atDev10},      // into a VLAN
		{l.worker, atDatabase},
	} {
		for _, a := range s.to.addrs() {
			f.to = append(f.to, a)
			var conn net.Conn
			var err error
			s.from.Do(t, func() {
				conn, err = new(net.Dialer).DialContext(t.Context(), "udp", netip.AddrPortFrom(a, sink).String())
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			go func() {
				for {
					select {
					case <-stop:
						return
					default:
					}
					if _, err := conn.Write([]byte("flood")); err == nil {
						f.sent.Add(1)
					}
					time.Sleep(50 * time.Microsecond)
				}
			}()
		}
	}
	return f
}

// arrivals says how much has arrived at each target.
func (f *flood) arrivals(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	for _, a := range f.to {
		_, _ = fmt.Fprintf(&b, "%s: %d\n", a, f.lab.arrived(t, a))
	}
	return b.String()
}

// blocked runs what while the flood is on, and fails if any of the flood gets through.
func (f *flood) blocked(t *testing.T, name string, what func()) {
	t.Helper()
	// settled waits until what's already past the rules has arrived.
	settled := func() string {
		last := f.arrivals(t)
		for range 50 {
			time.Sleep(300 * time.Millisecond)
			now := f.arrivals(t)
			if now == last {
				return now
			}
			last = now
		}
		t.Fatalf("%s: the flood keeps getting through:\n%s", name, last)
		return ""
	}
	before, sent := settled(), f.sent.Load()
	what()
	if after := settled(); after != before {
		t.Errorf("%s: some of the flood got through. Before:\n%safter:\n%s", name, before, after)
	}
	sent = f.sent.Load() - sent
	t.Logf("%s: %d datagrams sent", name, sent)
	if sent < 1000 {
		t.Errorf("%s: only %d datagrams sent, too few to say anything", name, sent)
	}
}

// TestVMEnforcementHoldsWhileReapplying: replacing the rules never lets anything through,
// and never holds up an SSH session on the management interface.
func TestVMEnforcementHoldsWhileReapplying(t *testing.T) {
	vmtest.RequireGuest(t)
	l := newLab(t)
	l.forwarding(t, true)
	f := l.startFlood(t)
	// Until it has, the kernel holds datagrams back that are already past the rules, while
	// it asks for the target's MAC address.
	for _, a := range f.to {
		eventually(t, "the flood to arrive while there's no table", func() bool { return l.arrived(t, a) > 100 })
	}
	session, err := dial(t, l.lan, "tcp", netip.MustParseAddrPort(hostMgmt.v4+":22"), patience)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()

	g := &Guard{Table: tableFor(t, theLabsHost()), VLANs: theLabsHost().VLANs}
	startGuard(t, g)
	f.blocked(t, "table in place", func() { time.Sleep(time.Second) })

	f.blocked(t, "swapping the rules 300 times", func() {
		for range 300 {
			if err := g.Table.swap(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	})
	if err := echo(session, patience); err != nil {
		t.Errorf("the SSH session broke: %v", err)
	}

	f.blocked(t, "the guard repairing its table 50 times", func() {
		want := g.want
		for range 50 {
			// A rule that does nothing, in a chain that the flood doesn't pass.
			mustNFT(t, "add", "rule", "inet", g.Table.Name, "worker_services", "counter")
			eventually(t, "the table to be back", func() bool {
				got, err := g.Table.listing(t.Context())
				return err == nil && got == want
			})
		}
	})
	if err := echo(session, patience); err != nil {
		t.Errorf("the SSH session broke: %v", err)
	}
}

// TestVMEnforcementReturnsAfterAFlush: someone flushes every rule on the host. That's the
// one gap the guard can't avoid, so it has to be short, and nothing that slipped in may
// last.
func TestVMEnforcementReturnsAfterAFlush(t *testing.T) {
	vmtest.RequireGuest(t)
	l := newLab(t)
	l.forwarding(t, true)
	g := &Guard{Table: tableFor(t, theLabsHost()), VLANs: theLabsHost().VLANs}
	startGuard(t, g)
	f := l.startFlood(t)
	f.blocked(t, "table in place", func() { time.Sleep(time.Second) })

	var worst time.Duration
	for range 20 {
		mustNFT(t, "flush", "ruleset")
		start := time.Now()
		eventually(t, "the table to be back", func() bool {
			_, err := g.Table.listing(t.Context())
			return err == nil
		})
		worst = max(worst, time.Since(start))
	}
	t.Logf("the longest gap after a flush was %s", worst)
	if worst > time.Second {
		t.Errorf("the table was away for %s after a flush, want under a second", worst)
	}
	// The flood opened UDP "connections" in the gaps. They must not live on. The kernel gives
	// up on a MAC address after three seconds, and on what it held back for it.
	time.Sleep(4 * time.Second)
	f.blocked(t, "after the flushes", func() { time.Sleep(time.Second) })
	if _, err := status.Read(g.StatusDir); err != nil {
		t.Errorf("status: %v", err)
	}
}

// TestVMARPSettings: a VLAN doesn't learn the host's other addresses, and the management
// interface stays as it was.
func TestVMARPSettings(t *testing.T) {
	vmtest.RequireGuest(t)
	l := newLab(t)
	setting := func(iface, name string) string {
		t.Helper()
		b, err := os.ReadFile("/proc/sys/net/ipv4/conf/" + iface + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	guarded := func(iface string) bool {
		return setting(iface, "arp_ignore") == "1" && setting(iface, "arp_announce") == "2"
	}
	management := func() string { return setting("eno1", "arp_ignore") + setting("eno1", "arp_announce") }
	before := management()

	// A device on vlan10 that thinks the management address is on its own network.
	l.dev10.Run(t, "ip", "route", "add", hostMgmt.v4+"/32", "dev", "eth0")
	answered := func() bool {
		l.dev10.Run(t, "ip", "neigh", "flush", "dev", "eth0")
		_, _ = dial(t, l.dev10, "udp", netip.MustParseAddrPort(hostMgmt.v4+":9"), impatience)
		return strings.Contains(l.dev10.Run(t, "ip", "neigh", "show", hostMgmt.v4), "lladdr")
	}
	if !answered() {
		t.Error("without the guard, the host doesn't answer ARP for its management address, so the test shows nothing")
	}

	h := theLabsHost()
	h.VLANs = append(h.VLANs, "vlan30") // which doesn't exist yet
	g := &Guard{Table: tableFor(t, h), VLANs: h.VLANs}
	startGuard(t, g)
	if !guarded("vlan10") || !guarded("vlan20") {
		t.Error("the ARP settings aren't there, although the guard is ready")
	}
	if answered() {
		t.Error("the host still answers ARP for its management address on a VLAN")
	}

	// Someone changes a setting, which nothing announces, and then vlan30 appears, which
	// the kernel does announce.
	if err := os.WriteFile("/proc/sys/net/ipv4/conf/vlan10/arp_ignore", []byte("0"), 0o600); err != nil {
		t.Fatal(err)
	}
	netnstest.Run(t, "ip", "link", "add", "vlan30", "type", "dummy")
	cleanUp(t, "ip", "link", "del", "vlan30")
	eventually(t, "the ARP settings of a new interface", func() bool { return guarded("vlan30") })
	eventually(t, "the ARP settings that were changed", func() bool { return guarded("vlan10") })
	if after := management(); after != before {
		t.Errorf("the management interface's ARP settings changed from %s to %s", before, after)
	}

	// Its traffic would now arrive on br30, where no rule expects it.
	netnstest.Run(t, "ip", "link", "add", "br30", "type", "bridge")
	netnstest.Run(t, "ip", "link", "set", "vlan30", "master", "br30")
	eventually(t, "a failed status for a VLAN interface in a bridge", func() bool {
		_, err := status.Read(g.StatusDir)
		return errors.Is(err, status.ErrFailed) && strings.Contains(err.Error(), "br30")
	})
	netnstest.Run(t, "ip", "link", "del", "br30")
	eventually(t, "a good status again", func() bool {
		_, err := status.Read(g.StatusDir)
		return err == nil
	})
}

// TestVMMulticastGroupsStayJoined: a switch that snoops on IGMP and MLD keeps delivering
// the eye's groups. It has to hear the reports, and the host has to hear its queries.
func TestVMMulticastGroupsStayJoined(t *testing.T) {
	vmtest.RequireGuest(t)
	host, sw := netnstest.Current(t), netnstest.New(t)
	netnstest.Join(t, host, "vlan10", sw, "port1")
	cleanUp(t, "ip", "link", "del", "vlan10")
	cleanUp(t, "nft", "flush", "ruleset")
	host.AddAddr(t, "vlan10", hostVLAN10.v4+"/26")
	host.AddAddr(t, "vlan10", hostVLAN10.v6+"/64")

	// The kernel's bridge is the switch. It asks who's listening every second, and forgets
	// a group after three without an answer. The unit is a hundredth of a second.
	sw.Run(t, "ip", "link", "add", "br0", "type", "bridge",
		"mcast_snooping", "1", "mcast_querier", "1", "mcast_igmp_version", "3", "mcast_mld_version", "2",
		"mcast_query_interval", "100", "mcast_query_response_interval", "50", "mcast_membership_interval", "300",
		"mcast_startup_query_interval", "100")
	sw.AddAddr(t, "br0", atDev10.v4+"/26")
	sw.AddAddr(t, "br0", atDev10.v6+"/64")
	sw.Run(t, "ip", "link", "set", "port1", "master", "br0")
	sw.Run(t, "ip", "link", "set", "br0", "up")

	h := theLabsHost()
	g := &Guard{Table: tableFor(t, h), VLANs: h.VLANs}
	startGuard(t, g)

	iface, err := net.InterfaceByName("vlan10")
	if err != nil {
		t.Fatal(err)
	}
	ssdp4, ssdp6 := net.ParseIP("239.255.255.250"), net.ParseIP("ff02::c")
	for _, network := range []string{"udp4", "udp6"} {
		conn, err := new(net.ListenConfig).ListenPacket(t.Context(), network, ":0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		if network == "udp4" {
			err = ipv4.NewPacketConn(conn).JoinGroup(iface, &net.UDPAddr{IP: ssdp4})
		} else {
			err = ipv6.NewPacketConn(conn).JoinGroup(iface, &net.UDPAddr{IP: ssdp6})
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	joined := func(group net.IP) bool {
		return strings.Contains(sw.Run(t, "bridge", "mdb", "show", "dev", "br0"), " "+group.String()+" ")
	}
	within(t, 20*time.Second, "the switch to learn both groups", func() bool { return joined(ssdp4) && joined(ssdp6) })
	for range 10 { // more than three times as long as the switch remembers
		time.Sleep(time.Second)
		if !joined(ssdp4) || !joined(ssdp6) {
			t.Fatalf("the switch forgot a group:\n%s", sw.Run(t, "bridge", "mdb", "show"))
		}
	}

	// The same without the queries coming in, to show that the test would notice.
	_, err = nft(t.Context(), `table inet lab_deaf {
	chain input {
		type filter hook input priority -300; policy accept;
		ip protocol igmp drop
		icmpv6 type mld-listener-query drop
	}
}`, "-f", "-")
	if err != nil {
		t.Fatal(err)
	}
	within(t, 20*time.Second, "the switch to forget both groups", func() bool { return !joined(ssdp4) && !joined(ssdp6) })
}
