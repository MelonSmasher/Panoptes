//go:build netns

package eye

import (
	"bytes"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
	"github.com/melonsmasher/panoptes/internal/netnstest"
	"github.com/melonsmasher/panoptes/internal/snmp"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// sent is what the host has sent, as a capture on its interface shows it.
type sent struct {
	asked, sought []string // whom it sent a message, and who it looked for by ARP
	messages      [][]byte
	other         []string
}

// capture records what the host sends on an interface, until the function that it returns is called.
func capture(t *testing.T, iface string) func() sent {
	t.Helper()
	all := binary.NativeEndian.Uint16([]byte{0, unix.ETH_P_ALL})
	i, err := net.InterfaceByName(iface)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(all))
	if err != nil {
		t.Fatal(err)
	}
	err = errors.Join(unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: all, Ifindex: i.Index}), unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 100_000}))
	if err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan sent)
	go func() {
		defer func() { _ = unix.Close(fd) }()
		var s sent
		buf := make([]byte, 65535)
		for {
			n, from, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				select {
				case <-stop:
					done <- s
					return
				default:
					continue
				}
			}
			if ll, ok := from.(*unix.SockaddrLinklayer); !ok || ll.Pkttype != unix.PACKET_OUTGOING || n < 42 {
				continue
			}
			switch p := buf[14:n]; binary.BigEndian.Uint16(buf[12:]) {
			case unix.ETH_P_ARP:
				s.sought = append(s.sought, netip.AddrFrom4([4]byte(p[24:28])).String())
			case unix.ETH_P_IP:
				if p[9] == unix.IPPROTO_IGMP && p[16]>>4 == 14 {
					continue // the kernel says which multicast groups it's in, whenever an interface comes up
				}
				udp := p[int(p[0]&15)*4:]
				to := netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[16:20])), binary.BigEndian.Uint16(udp[2:]))
				if p[9] != unix.IPPROTO_UDP || to.Port() != snmp.DefaultPort {
					s.other = append(s.other, fmt.Sprintf("protocol %d to %v", p[9], to))
					continue
				}
				s.asked, s.messages = append(s.asked, to.Addr().String()), append(s.messages, bytes.Clone(udp[8:]))
			}
		}
	}()
	return func() sent { close(stop); return <-done }
}

// What really goes out when a network is asked: one message without a login to each address, and nothing at all to
// what's excluded, not even the question who has that address.
func TestNetnsWhatIsSentToANetwork(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	host := netnstest.Current(t)
	run := func(ns *netnstest.NS, args string) { t.Helper(); ns.Run(t, "ip", strings.Fields(args)...) }
	run(host, "link add vlan30 type bridge")
	run(host, "link set vlan30 up")
	host.AddAddr(t, "vlan30", "192.0.2.1/27")
	plug := func(port, ip string) *netnstest.NS {
		ns := netnstest.New(t)
		netnstest.Join(t, host, port, ns, "eth0")
		run(host, "link set "+port+" master vlan30")
		ns.AddAddr(t, "eth0", ip+"/27")
		return ns
	}
	agent := func(port, ip, engine string, o snmptest.Options) {
		o.Contexts, o.EngineID = map[string]*snmptest.View{"": snmptest.NewView()}, []byte("\x80\x00\x7e\xd9\x04"+engine)
		plug(port, ip).Do(t, func() { snmptest.NewAgent(o).ServeAt(t, netip.AddrPortFrom(netip.MustParseAddr(ip), snmp.DefaultPort)) })
	}
	user := []snmptest.User{{Name: "panoptes", Auth: snmptest.SHA256, Priv: snmptest.AES128, AuthPassphrase: "a made-up passphrase", PrivPassphrase: "another made-up one"}}
	agent("switch", "192.0.2.2", "core", snmptest.Options{Users: user})
	agent("ap", "192.0.2.9", "attic", snmptest.Options{Users: user, Community: "public"})
	agent("old", "192.0.2.10", "old", snmptest.Options{Community: "public"}) // SNMPv2c alone
	agent("private", "192.0.2.17", "private", snmptest.Options{Users: user}) // excluded
	plug("printer", "192.0.2.11")                                            // it has no SNMP at all
	echo := plug("odd", "192.0.2.12")                                        // it sends back what it gets
	echo.Do(t, func() {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 12), Port: snmp.DefaultPort})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		go func() {
			buf := make([]byte, 2000)
			for {
				n, from, err := c.ReadFromUDP(buf)
				if errors.Is(err, net.ErrClosed) {
					return
				} else if err == nil {
					_, _ = c.WriteToUDP(buf[:n], from)
				}
			}
		}()
	})

	around := office()
	around.Central = []netip.Addr{netip.MustParseAddr("192.0.2.5")}
	p := mustPlan(t, &enrollv1.EyeConfig{
		Version: 1, Ranges: []*enrollv1.Range{attached("office", "home", "192.0.2.0/27", "vlan30")},
		EngineDiscoveries: []*enrollv1.EngineDiscovery{askIn("gear", "home", "192.0.2.0/27", 0)},
		Exclusions:        []*enrollv1.Exclusion{{Prefix: attached("", "", "192.0.2.16/29", "").GetPrefix()}},
	}, around)
	if len(p.asks) != 1 {
		t.Fatalf("these are asked: %v, with the problems %v", p.asks, p.problems)
	}
	stop := capture(t, "vlan30")
	chunk := snmp.AskNetwork(t.Context(), p.asks[0].Network, func(ip netip.Addr) (int, bool) { return 0, !p.asks[0].leave(ip) }, func() error { return nil })
	time.Sleep(200 * time.Millisecond)
	got := stop()

	var found []string
	for _, r := range chunk.GetEngineDiscovery().GetRows() {
		ip, _ := netip.AddrFromSlice(r.GetIp())
		found = append(found, fmt.Sprintf("%v %s", ip, r.GetEngine().GetId()[5:]))
	}
	if want := []string{"192.0.2.2 core", "192.0.2.9 attic"}; !slices.Equal(found, want) || !chunk.GetHeader().GetComplete() {
		t.Errorf("it found %q, want %q, with the errors %v", found, want, chunk.GetHeader().GetErrors())
	}
	// The kernel only sends to those that have an address, after it has looked for all of them.
	if want := []string{"192.0.2.2", "192.0.2.9", "192.0.2.10", "192.0.2.11", "192.0.2.12"}; !slices.Equal(got.asked, want) {
		t.Errorf("messages went to %v, want %v", got.asked, want)
	}
	if len(got.other) > 0 {
		t.Errorf("it also sent %v", got.other)
	}
	var want []string
	for i := 2; i <= 30; i++ {
		if i != 5 && (i < 16 || i > 23) {
			want = append(want, fmt.Sprintf("192.0.2.%d", i))
		}
	}
	times := len(got.sought)
	slices.SortFunc(got.sought, func(a, b string) int { return netip.MustParseAddr(a).Compare(netip.MustParseAddr(b)) })
	if sought := slices.Compact(got.sought); !slices.Equal(sought, want) {
		t.Errorf("it looked for %v, want %v", sought, want)
	}
	t.Logf("%d messages and %d ARP requests went out", len(got.asked), times)
	for i, msg := range got.messages {
		var m struct {
			Version int
			Header  struct {
				ID, MaxSize int
				Flags       []byte
				Model       int
			}
			Security []byte
			Data     asn1.RawValue
		}
		var s struct {
			EngineID         []byte
			Boots, Time      int
			User, Auth, Priv []byte
		}
		_, err := asn1.Unmarshal(msg, &m)
		_, sErr := asn1.Unmarshal(m.Security, &s)
		if errors.Join(err, sErr) != nil || m.Version != 3 || !bytes.Equal(m.Header.Flags, []byte{4}) || len(s.EngineID)+len(s.User)+len(s.Auth)+len(s.Priv) != 0 {
			t.Errorf("%s got %x: %+v, %+v, %v", got.asked[i], msg, m, s, errors.Join(err, sErr))
		}
	}
}

// A network that's asked can be larger than one that the host is in, and parts of it can lead elsewhere. A message only
// goes to one host at a time, and only out where the guard is.
func TestNetnsWhichWayTheQuestionsGo(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	host := netnstest.Current(t)
	run := func(args string) { t.Helper(); host.Run(t, "ip", strings.Fields(args)...) }
	bridge := func(name, address string) {
		run("link add " + name + " type bridge")
		run("link set " + name + " up")
		host.AddAddr(t, name, address)
		// A bridge that nobody is on has no carrier, and then nothing goes out.
		ns := netnstest.New(t)
		netnstest.Join(t, host, "p"+name[len(name)-4:], ns, "eth0")
		run("link set p" + name[len(name)-4:] + " master " + name)
	}
	const containers = "br-0123456789ab"
	bridge("vlan30", "10.0.0.1/28")
	bridge("vlan40", "10.0.0.33/28")
	bridge("eno9", "10.0.0.49/28")     // the guard isn't there
	bridge(containers, "10.0.0.81/28") // Docker's
	bridge("vlan50", "10.0.0.97/28")   // it's in another address space
	run("route add 10.0.0.0/25 via 10.0.0.2 dev vlan30")
	run("route add 10.0.0.72/29 via 10.0.0.50 dev eno9") // a part of it that leads somewhere else
	run("route add unreachable 10.0.0.64/30")

	dir := t.TempDir()
	writeGuard(t, dir, status.OK, 0, "vlan30", "vlan40", "vlan50")
	guard := &sentry{dir: dir}
	guard.set([]string{containers}, []string{"vlan30"}) // even if somebody says that the host is managed through it
	p := mustPlan(t, &enrollv1.EyeConfig{
		Version: 1, Ranges: []*enrollv1.Range{attached("office", "home", "10.0.0.0/28", "vlan30"), attached("lab", "lab", "10.0.0.96/28", "vlan50")},
		EngineDiscoveries: []*enrollv1.EngineDiscovery{askIn("gear", "home", "10.0.0.0/25", 0)},
	}, surroundings{VLANs: []string{"vlan30", "vlan40", "vlan50"}, Egress: map[netip.Addr]string{}})
	if len(p.asks) != 1 {
		t.Fatalf("these are asked: %v, with the problems %v", p.asks, p.problems)
	}
	captured := map[string]func() sent{}
	for _, name := range []string{"vlan30", "vlan40", "vlan50", "eno9", containers} {
		captured[name] = capture(t, name)
	}
	a := &asker{past: openAskLog(""), log: slog.New(slog.DiscardHandler), guard: guard.check, ask: snmp.AskNetwork, keep: func(uint64, *envelopev1.SnapshotChunk) {},
		way: askThrough(guard, collect.WayTo, false)}
	a.once(t.Context(), &asking{what: p.asks[0]})
	time.Sleep(200 * time.Millisecond)
	sought := func(name string) (all []string) {
		s := captured[name]()
		all = append(s.sought, s.asked...)
		slices.SortFunc(all, func(a, b string) int { return netip.MustParseAddr(a).Compare(netip.MustParseAddr(b)) })
		return slices.Compact(all)
	}
	from := func(first, last int) (all []string) {
		for i := first; i <= last; i++ {
			all = append(all, fmt.Sprintf("10.0.0.%d", i))
		}
		return all
	}
	// All that's behind the router of vlan30 goes to that. Nobody is there, so it's only looked for. To the kernel, the
	// first address of a network is one that a host can have.
	for name, want := range map[string][]string{"vlan30": from(2, 14), "vlan40": append(from(32, 32), from(34, 46)...), "vlan50": nil, "eno9": nil, containers: nil} {
		if got := sought(name); !slices.Equal(got, want) {
			t.Errorf("on %s, it looked for or asked %v, want %v", name, got, want)
		}
	}
}

// netnsBridge sets up a bridge with one host address and a live peer namespace, returning the peer.
func netnsBridge(t *testing.T, host *netnstest.NS, name, hostAddr, peerAddr string) *netnstest.NS {
	t.Helper()
	run := func(args string) { t.Helper(); host.Run(t, "ip", strings.Fields(args)...) }
	run("link add " + name + " type bridge")
	run("link set " + name + " up")
	host.AddAddr(t, name, hostAddr)
	ns := netnstest.New(t)
	port := "p" + name[max(0, len(name)-4):]
	netnstest.Join(t, host, port, ns, "eth0")
	run("link set " + port + " master " + name)
	if peerAddr != "" {
		ns.AddAddr(t, "eth0", peerAddr)
	}
	return ns
}

func uniqueSent(s sent) []string {
	all := append(slices.Clone(s.sought), s.asked...)
	slices.SortFunc(all, func(a, b string) int { return netip.MustParseAddr(a).Compare(netip.MustParseAddr(b)) })
	return slices.Compact(all)
}

// When the interface of an attached range goes down, nothing falls back to the default route, whether asking a network
// or reading a device.
func TestNetnsInterfaceDownDoesNotUseDefaultRoute(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	host := netnstest.Current(t)
	netnsBridge(t, host, "eno1", "10.99.0.1/28", "10.99.0.2/28")
	netnsBridge(t, host, "vlan30", "10.20.0.1/28", "10.20.0.2/28")
	host.Run(t, "ip", "route", "add", "default", "via", "10.99.0.2", "dev", "eno1")

	dir := t.TempDir()
	now, err := status.Now()
	if err != nil {
		t.Fatal(err)
	}
	if err := status.Write(dir, status.Status{State: status.OK, VLANs: []string{"vlan30"}, Management: []string{"eno1"}, Checked: now}); err != nil {
		t.Fatal(err)
	}
	guard := &sentry{dir: dir}
	p := mustPlan(t, &enrollv1.EyeConfig{
		Version:               1,
		Ranges:                []*enrollv1.Range{attached("office", "home", "10.20.0.0/28", "vlan30")},
		EngineDiscoveries:     []*enrollv1.EngineDiscovery{askIn("gear", "home", "10.20.0.0/28", 0)},
		InfrastructureDevices: []*enrollv1.InfrastructureDevice{infra("sw", "10.20.0.5")},
	}, surroundings{VLANs: []string{"vlan30"}, Management: []string{"eno1"}, Egress: map[netip.Addr]string{}})
	if len(p.asks) != 1 || len(p.snmp.Devices) != 1 {
		t.Fatalf("planned asks=%v devices=%v problems=%v", p.asks, p.snmp.Devices, p.problems)
	}

	// Take vlan30 down so the kernel routes 10.20.0.0/28 out the guarded default route eno1.
	host.Run(t, "ip", "link", "set", "vlan30", "down")
	if way, err := collect.WayTo(netip.MustParseAddr("10.20.0.5")); err != nil || way.Interface != "eno1" {
		t.Fatalf("with vlan30 down, WayTo(10.20.0.5) = %+v, %v; want eno1", way, err)
	}

	stop := capture(t, "eno1")
	a := &asker{
		past: openAskLog(""), log: slog.New(slog.DiscardHandler), guard: guard.check, ask: snmp.AskNetwork,
		keep: func(uint64, *envelopev1.SnapshotChunk) {}, way: askThrough(guard, collect.WayTo, false),
	}
	a.once(t.Context(), &asking{what: p.asks[0]})
	time.Sleep(200 * time.Millisecond)
	if got := uniqueSent(stop()); len(got) != 0 {
		t.Errorf("with vlan30 down, packets left by the default route eno1: %v", got)
	}
	if _, err := wayOut(guard, collect.WayTo, netip.MustParseAddr("10.20.0.5"), p.snmp.Devices[0].Ways); err == nil || !strings.Contains(err.Error(), "eno1") || !strings.Contains(err.Error(), "vlan30") {
		t.Errorf("wayOut for ordinary reading returned %v, want refusal mentioning eno1 and vlan30", err)
	}
}

// An attached public range (not declared as owned) is asked on its own interface while up, and never leaks onto the
// default route when its interface goes down.
func TestNetnsAttachedPublicRange(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	host := netnstest.Current(t)
	netnsBridge(t, host, "eno1", "10.99.0.1/28", "10.99.0.2/28")
	netnsBridge(t, host, "vlan30", "198.51.100.1/28", "198.51.100.2/28")
	host.Run(t, "ip", "route", "add", "default", "via", "10.99.0.2", "dev", "eno1")

	dir := t.TempDir()
	now, err := status.Now()
	if err != nil {
		t.Fatal(err)
	}
	if err := status.Write(dir, status.Status{State: status.OK, VLANs: []string{"vlan30"}, Management: []string{"eno1"}, Checked: now}); err != nil {
		t.Fatal(err)
	}
	guard := &sentry{dir: dir}
	p := mustPlan(t, &enrollv1.EyeConfig{
		Version: 1,
		Ranges:  []*enrollv1.Range{attached("pub", "home", "198.51.100.0/28", "vlan30")},
		EngineDiscoveries: []*enrollv1.EngineDiscovery{
			askIn("pub-ok", "home", "198.51.100.0/28", 0),
			askIn("pub-wider", "home", "198.51.100.0/27", 0), // wider than the attached range: must be refused
		},
	}, surroundings{VLANs: []string{"vlan30"}, Management: []string{"eno1"}, Egress: map[netip.Addr]string{}})
	if len(p.asks) != 1 || p.asks[0].ID != "pub-ok" || len(p.problems) != 1 {
		t.Fatalf("planned asks=%v problems=%v", p.asks, p.problems)
	}
	a := &asker{
		past: openAskLog(""), log: slog.New(slog.DiscardHandler), guard: guard.check, ask: snmp.AskNetwork,
		keep: func(uint64, *envelopev1.SnapshotChunk) {}, way: askThrough(guard, collect.WayTo, false),
	}

	// While vlan30 is up, asking stays on vlan30 and sends nothing on eno1.
	stopVLAN, stopDefault := capture(t, "vlan30"), capture(t, "eno1")
	a.once(t.Context(), &asking{what: p.asks[0]})
	time.Sleep(200 * time.Millisecond)
	var want []string
	for i := 2; i <= 14; i++ {
		want = append(want, fmt.Sprintf("198.51.100.%d", i))
	}
	if got := uniqueSent(stopVLAN()); !slices.Equal(got, want) {
		t.Errorf("while vlan30 is up, it looked for or asked %v, want %v", got, want)
	}
	if got := uniqueSent(stopDefault()); len(got) != 0 {
		t.Errorf("while vlan30 is up, eno1 saw %v", got)
	}

	// Once vlan30 goes down, nothing leaks out eno1 toward the internet.
	host.Run(t, "ip", "link", "set", "vlan30", "down")
	if way, err := collect.WayTo(netip.MustParseAddr("198.51.100.5")); err != nil || way.Interface != "eno1" {
		t.Fatalf("with vlan30 down, WayTo(198.51.100.5) = %+v, %v; want eno1", way, err)
	}
	stopDefault = capture(t, "eno1")
	a.once(t.Context(), &asking{what: p.asks[0]})
	time.Sleep(200 * time.Millisecond)
	if got := uniqueSent(stopDefault()); len(got) != 0 {
		t.Errorf("with vlan30 down, the public range leaked onto eno1: %v", got)
	}
}

// With two address spaces, nothing is sent directly through another space's interface even when that interface's real
// subnet is larger than its declared range, and asking a network never leaves through another space's interface at all.
func TestNetnsTwoAddressSpaces(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	host := netnstest.Current(t)
	netnsBridge(t, host, "vlan30", "10.0.0.1/28", "10.0.0.2/28")
	// vlan50's real kernel subnet is /23 (10.0.4.0..10.0.5.255), larger than lab's declared 10.0.4.0/24 range.
	netnsBridge(t, host, "vlan50", "10.0.4.1/23", "10.0.4.2/23")
	// vlan60 belongs to lab via cfg.Interfaces alone (no attached range), with a routed network behind it.
	netnsBridge(t, host, "vlan60", "10.0.6.1/28", "10.0.6.2/28")
	host.Run(t, "ip", "route", "add", "10.0.7.0/28", "via", "10.0.6.2", "dev", "vlan60")

	dir := t.TempDir()
	writeGuard(t, dir, status.OK, 0, "vlan30", "vlan50", "vlan60")
	guard := &sentry{dir: dir}
	p := mustPlan(t, &enrollv1.EyeConfig{
		Version:    1,
		Interfaces: []*enrollv1.Interface{{Name: "vlan60", AddressSpaceId: "lab"}},
		Ranges: []*enrollv1.Range{
			attached("office", "home", "10.0.0.0/28", "vlan30"),
			attached("lab-half", "lab", "10.0.4.0/24", "vlan50"),
		},
		Exclusions: []*enrollv1.Exclusion{{AddressSpaceId: proto.String("lab"), Prefix: ipPrefix("10.0.5.5/32")}},
		EngineDiscoveries: []*enrollv1.EngineDiscovery{
			askIn("larger-subnet", "home", "10.0.5.0/28", 0),
			askIn("routed-other", "home", "10.0.7.0/28", 0),
			askIn("own", "home", "10.0.0.0/28", 0),
		},
		InfrastructureDevices: []*enrollv1.InfrastructureDevice{
			infra("direct-other", "10.0.5.5"),
			infra("routed-other", "10.0.7.5"),
		},
	}, surroundings{VLANs: []string{"vlan30", "vlan50", "vlan60"}, Egress: map[netip.Addr]string{}})
	if len(p.asks) != 3 || len(p.snmp.Devices) != 2 {
		t.Fatalf("planned asks=%v devices=%v problems=%v", p.asks, p.snmp.Devices, p.problems)
	}

	captured := map[string]func() sent{
		"vlan30": capture(t, "vlan30"),
		"vlan50": capture(t, "vlan50"),
		"vlan60": capture(t, "vlan60"),
	}
	a := &asker{
		past: openAskLog(""), log: slog.New(slog.DiscardHandler), guard: guard.check, ask: snmp.AskNetwork,
		keep: func(uint64, *envelopev1.SnapshotChunk) {}, way: askThrough(guard, collect.WayTo, false),
	}
	for _, ask := range p.asks {
		a.once(t.Context(), &asking{what: ask})
	}
	time.Sleep(200 * time.Millisecond)

	var wantHome []string
	for i := 2; i <= 14; i++ {
		wantHome = append(wantHome, fmt.Sprintf("10.0.0.%d", i))
	}
	if got := uniqueSent(captured["vlan30"]()); !slices.Equal(got, wantHome) {
		t.Errorf("on vlan30, it looked for or asked %v, want %v", got, wantHome)
	}
	if got := uniqueSent(captured["vlan50"]()); len(got) != 0 {
		t.Errorf("on vlan50 (another space, real /23 larger than declared /24), it sent %v", got)
	}
	if got := uniqueSent(captured["vlan60"]()); len(got) != 0 {
		t.Errorf("on vlan60 (another space via Interfaces, routed), it sent %v", got)
	}

	// Ordinary readings also refuse a direct route on another space's interface, while allowing a routed one.
	if _, err := wayOut(guard, collect.WayTo, netip.MustParseAddr("10.0.5.5"), p.snmp.Devices[0].Ways); err == nil || !strings.Contains(err.Error(), "vlan50") {
		t.Errorf("wayOut for direct-other returned %v, want refusal for vlan50", err)
	}
	if way, err := wayOut(guard, collect.WayTo, netip.MustParseAddr("10.0.7.5"), p.snmp.Devices[1].Ways); err != nil || way.Interface != "vlan60" {
		t.Errorf("wayOut for routed-other returned %+v, %v; want vlan60 allowed", way, err)
	}
}

// A guard blip and recovery within one second while an exclusion arrives must stop both asking and ordinary readings
// immediately via sentry.allows checking held, without waiting for the 1s guard cache to expire.
func TestNetnsExclusionWhileGuardIsDown(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	host := netnstest.Current(t)
	peer := netnsBridge(t, host, "vlan30", "10.0.0.1/28", "10.0.0.5/28")
	view, err := snmptest.ParseWalk(strings.NewReader(`
.1.3.6.1.2.1.1.1.0 = STRING: "A small switch"
.1.3.6.1.2.1.1.2.0 = OID: .1.3.6.1.4.1.32473.1
.1.3.6.1.2.1.1.5.0 = STRING: "closet"
.1.3.6.1.2.1.2.2.1.1.1 = INTEGER: 1
.1.3.6.1.2.1.2.2.1.2.1 = STRING: "port1"
`))
	if err != nil {
		t.Fatal(err)
	}
	var agent *snmptest.Agent
	peer.Do(t, func() {
		agent = snmptest.NewAgent(snmptest.Options{
			Community: "public",
			Users:     []snmptest.User{{Name: "panoptes", Auth: snmptest.SHA256, Priv: snmptest.AES128, AuthPassphrase: "a made-up passphrase", PrivPassphrase: "another made-up one"}},
			Contexts:  map[string]*snmptest.View{"": view},
			EngineID:  []byte("\x80\x00\x7e\xd9\x04closet"),
		})
		agent.ServeAt(t, netip.MustParseAddrPort("10.0.0.5:161"))
	})

	dir := t.TempDir()
	writeGuard(t, dir, status.OK, 0, "vlan30")
	guard := &sentry{dir: dir}
	var tripped atomic.Bool
	route := func(ip netip.Addr) (collect.Way, error) {
		// Right after 10.0.0.2 is asked (within the 1s guard cache), the guard drops, look() sets held, and the guard recovers.
		if ip == netip.MustParseAddr("10.0.0.3") && tripped.CompareAndSwap(false, true) {
			writeGuard(t, dir, status.Failed, 0, "vlan30")
			guard.hold(true)
			writeGuard(t, dir, status.OK, 0, "vlan30")
		}
		return collect.WayTo(ip)
	}

	stop := capture(t, "vlan30")
	way := askThrough(guard, route, false)
	chunk := snmp.AskNetwork(t.Context(), snmp.Network{ID: "gear", Space: "home", Prefix: netip.MustParsePrefix("10.0.0.0/28"), Every: time.Hour}, func(ip netip.Addr) (int, bool) {
		idx, err := way(ip, snmp.Ways{Only: []string{"vlan30"}})
		return idx, err == nil
	}, guard.check)
	time.Sleep(200 * time.Millisecond)
	got := uniqueSent(stop())
	if !tripped.Load() {
		t.Fatal("the guard blip never happened")
	}
	if chunk.GetHeader().GetComplete() {
		t.Errorf("asking finished as complete while held: %v", chunk.GetHeader())
	}
	if errs := chunk.GetHeader().GetErrors(); len(errs) == 0 || errs[0].GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD {
		t.Errorf("expected GUARD error, got %v", errs)
	}
	if rows := chunk.GetEngineDiscovery().GetRows(); len(rows) != 0 {
		t.Errorf("an excluded address answered while held: %v", rows)
	}
	if slices.Contains(got, "10.0.0.5") || slices.Contains(got, "10.0.0.3") {
		t.Errorf("messages went out while held: %v", got)
	}

	// Ordinary reading: once the first request primes the 1s guard cache, a sub-second guard blip + hold stops the next request.
	guard.hold(false)
	var mu sync.Mutex
	calls := 0
	poller, err := snmp.NewPoller(snmp.Options{
		Guard:  guard.check,
		Report: func(snmp.Result) {},
		Way: func(to netip.Addr, w snmp.Ways) (int, error) {
			mu.Lock()
			calls++
			c := calls
			mu.Unlock()
			if c == 3 { // 1: open, 2: system Get (caches guard OK for 1s), 3: next table check (< 1s later)
				writeGuard(t, dir, status.Failed, 0, "vlan30")
				guard.hold(true)
				writeGuard(t, dir, status.OK, 0, "vlan30")
			}
			w2, err := wayOut(guard, collect.WayTo, to, w)
			return w2.Index, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer poller.Stop()
	d := snmp.Device{
		ID: "sw", Address: netip.MustParseAddrPort("10.0.0.5:161"), Profile: snmp.ProfileStandard,
		Credentials: snmp.Credentials{Community: snmp.NewSecret("public")},
		Ways:        snmp.Ways{Only: []string{"vlan30"}},
		Off:         []envelopev1.Method{envelopev1.Method_METHOD_SNMP_INTERFACES, envelopev1.Method_METHOD_SNMP_ADDRESSES, envelopev1.Method_METHOD_SNMP_LLDP, envelopev1.Method_METHOD_SNMP_CDP, envelopev1.Method_METHOD_SNMP_FDB, envelopev1.Method_METHOD_SNMP_NEIGHBORS},
	}
	// Keep system off-exempt and test interfaces via Test() without background schedule racing with it.
	d.Off = nil
	d.Intervals = map[envelopev1.Method]time.Duration{
		envelopev1.Method_METHOD_SNMP_SYSTEM:     time.Hour,
		envelopev1.Method_METHOD_SNMP_INTERFACES: time.Hour,
		envelopev1.Method_METHOD_SNMP_ADDRESSES:  time.Hour,
		envelopev1.Method_METHOD_SNMP_LLDP:       time.Hour,
		envelopev1.Method_METHOD_SNMP_FDB:        time.Hour,
		envelopev1.Method_METHOD_SNMP_NEIGHBORS:  time.Hour,
	}
	// Reset requests counter by checking count before Test; hold briefly before Apply so background poll waits.
	guard.hold(true)
	if err := poller.Apply(snmp.Config{Version: 1, Devices: []snmp.Device{d}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	before := len(agent.Requests())
	mu.Lock()
	calls = 0
	mu.Unlock()
	guard.hold(false)
	report, err := poller.Test(t.Context(), "sw")
	if err != nil {
		t.Fatal(err)
	}
	if report.Failure != nil {
		t.Fatalf("system failed before hold tripped: %v", report.Failure)
	}
	if len(report.Checks) == 0 || report.Checks[0].State != snmp.CheckFailed || !strings.Contains(report.Checks[0].Message, errHeld.Error()) {
		t.Errorf("after hold tripped, first check was %+v, want CheckFailed with %q", report.Checks, errHeld)
	}
	if sent := len(agent.Requests()) - before; sent != 1 {
		t.Errorf("ordinary reading sent %d requests after system, want only the 1 before hold", sent)
	}
}

// With several equal routes (ECMP), both asking a network (sendThrough) and ordinary readings (sendOnlyThrough) send
// only through the checked interface and never leak onto an unguarded equal route.
func TestNetnsEqualRoutes(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	host := netnstest.Current(t)
	r1 := netnsBridge(t, host, "vlan30", "10.0.0.1/28", "10.0.0.2/28")
	netnsBridge(t, host, "eno9", "10.0.1.1/28", "10.0.1.2/28") // unguarded equal route
	host.Run(t, "ip", "route", "add", "10.0.2.0/27",
		"nexthop", "via", "10.0.0.2", "dev", "vlan30", "weight", "1",
		"nexthop", "via", "10.0.1.2", "dev", "eno9", "weight", "1")

	vlanLink, err := net.InterfaceByName("vlan30")
	if err != nil {
		t.Fatal(err)
	}
	var onVLAN, onUnguarded []string
	var pinTarget netip.Addr
	for i := 1; i <= 30; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("10.0.2.%d", i))
		way, err := collect.WayTo(ip)
		if err != nil {
			t.Fatalf("WayTo(%v): %v", ip, err)
		}
		switch way.Interface {
		case "vlan30":
			onVLAN = append(onVLAN, ip.String())
		case "eno9":
			onUnguarded = append(onUnguarded, ip.String())
			if !pinTarget.IsValid() {
				pinTarget = ip
			}
		}
	}
	if len(onVLAN) == 0 || len(onUnguarded) == 0 {
		t.Fatalf("ECMP did not split 10.0.2.0/27 across both routes: vlan30=%d eno9=%d", len(onVLAN), len(onUnguarded))
	}

	dir := t.TempDir()
	writeGuard(t, dir, status.OK, 0, "vlan30")
	guard := &sentry{dir: dir}

	// Part 1: End-to-end asking with collect.WayTo only asks the addresses routed through guarded vlan30, never eno9.
	stopVLAN, stopENO9 := capture(t, "vlan30"), capture(t, "eno9")
	p := mustPlan(t, &enrollv1.EyeConfig{
		Version:           1,
		EngineDiscoveries: []*enrollv1.EngineDiscovery{askIn("ecmp", "home", "10.0.2.0/27", 0)},
	}, surroundings{VLANs: []string{"vlan30"}, Egress: map[netip.Addr]string{}})
	a := &asker{
		past: openAskLog(""), log: slog.New(slog.DiscardHandler), guard: guard.check, ask: snmp.AskNetwork,
		keep: func(uint64, *envelopev1.SnapshotChunk) {}, way: askThrough(guard, collect.WayTo, false),
	}
	a.once(t.Context(), &asking{what: p.asks[0]})
	time.Sleep(200 * time.Millisecond)
	vlanGot, eno9Got := stopVLAN(), stopENO9()
	slices.SortFunc(vlanGot.asked, func(a, b string) int { return netip.MustParseAddr(a).Compare(netip.MustParseAddr(b)) })
	if got := slices.Compact(vlanGot.asked); !slices.Equal(got, onVLAN) {
		t.Errorf("on vlan30, it asked %v, want %v", got, onVLAN)
	}
	if got := uniqueSent(eno9Got); len(got) != 0 {
		t.Errorf("on unguarded eno9, AskNetwork leaked %v", got)
	}

	// Part 2: Pinning egress in sendThrough (IP_PKTINFO IfIndex) overrides the kernel's ECMP pick even for addresses
	// whose default ECMP nexthop is eno9 (modeling L4-hash divergence or a multipath flip between lookup and send).
	stopVLAN, stopENO9 = capture(t, "vlan30"), capture(t, "eno9")
	snmp.AskNetwork(t.Context(), snmp.Network{ID: "ecmp-pin", Space: "home", Prefix: netip.MustParsePrefix("10.0.2.0/27"), Every: time.Hour}, func(ip netip.Addr) (int, bool) {
		if slices.Contains(onUnguarded, ip.String()) {
			return vlanLink.Index, true
		}
		return 0, false
	}, guard.check)
	time.Sleep(200 * time.Millisecond)
	vlanGot, eno9Got = stopVLAN(), stopENO9()
	slices.SortFunc(vlanGot.asked, func(a, b string) int { return netip.MustParseAddr(a).Compare(netip.MustParseAddr(b)) })
	if got := slices.Compact(vlanGot.asked); !slices.Equal(got, onUnguarded) {
		t.Errorf("with sendThrough pinned to vlan30, vlan30 asked %v, want %v", got, onUnguarded)
	}
	if got := uniqueSent(eno9Got); len(got) != 0 {
		t.Errorf("with sendThrough pinned to vlan30, packets still leaked onto eno9: %v", got)
	}

	// Part 3: Ordinary readings use sendOnlyThrough (IP_UNICAST_IF), so even for pinTarget (whose default ECMP nexthop
	// is eno9), the session goes out vlan30 to r1 and never leaks onto eno9.
	view, err := snmptest.ParseWalk(strings.NewReader(`
.1.3.6.1.2.1.1.1.0 = STRING: "A routed switch"
.1.3.6.1.2.1.1.2.0 = OID: .1.3.6.1.4.1.32473.1
.1.3.6.1.2.1.1.5.0 = STRING: "ecmp-sw"
`))
	if err != nil {
		t.Fatal(err)
	}
	r1.Run(t, "ip", "addr", "add", pinTarget.String()+"/32", "dev", "lo")
	r1.Do(t, func() {
		snmptest.NewAgent(snmptest.Options{Community: "public", Contexts: map[string]*snmptest.View{"": view}}).ServeAt(t, netip.AddrPortFrom(pinTarget, snmp.DefaultPort))
	})
	poller, err := snmp.NewPoller(snmp.Options{
		Guard:  guard.check,
		Report: func(snmp.Result) {},
		Way: func(netip.Addr, snmp.Ways) (int, error) {
			return vlanLink.Index, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer poller.Stop()
	// Hold while applying so only the explicit Test() call below sends packets.
	guard.hold(true)
	if err := poller.Apply(snmp.Config{Version: 1, Devices: []snmp.Device{{
		ID: "ecmp-sw", Address: netip.AddrPortFrom(pinTarget, snmp.DefaultPort), Profile: snmp.ProfileStandard,
		Credentials: snmp.Credentials{Community: snmp.NewSecret("public")},
		Off:         []envelopev1.Method{envelopev1.Method_METHOD_SNMP_INTERFACES, envelopev1.Method_METHOD_SNMP_ADDRESSES, envelopev1.Method_METHOD_SNMP_LLDP, envelopev1.Method_METHOD_SNMP_CDP, envelopev1.Method_METHOD_SNMP_FDB, envelopev1.Method_METHOD_SNMP_NEIGHBORS},
	}}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	guard.hold(false)
	stopENO9 = capture(t, "eno9")
	report, err := poller.Test(t.Context(), "ecmp-sw")
	if err != nil || report.Failure != nil || report.System.GetSysName() != "ecmp-sw" {
		t.Fatalf("ordinary reading pinned to vlan30: report=%+v err=%v", report, err)
	}
	time.Sleep(100 * time.Millisecond)
	if got := uniqueSent(stopENO9()); len(got) != 0 {
		t.Errorf("with sendOnlyThrough pinned to vlan30, ordinary reading leaked onto eno9: %v", got)
	}
}
