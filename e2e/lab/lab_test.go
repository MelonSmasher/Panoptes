package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/probe"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
	"github.com/melonsmasher/panoptes/internal/ingest/single"
	"github.com/melonsmasher/panoptes/internal/parsers/dhcp"
	"github.com/melonsmasher/panoptes/internal/parsers/lldpcdp"
	"github.com/melonsmasher/panoptes/internal/parsers/mdns"
	"github.com/melonsmasher/panoptes/internal/parsers/ssdp"
	"github.com/melonsmasher/panoptes/internal/snmp"
)

func testHost(t *testing.T, args ...string) *host {
	t.Helper()
	h, err := parseHost(append([]string{"--mac", "00:00:5e:00:53:01"}, args...))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestMoreHosts(t *testing.T) {
	t.Parallel()
	h := testHost(t, "--ip", "192.0.2.32/24", "--more", "11")
	if mac, ip := h.nth(11); mac.String() != "00:00:5e:00:53:0c" || ip.String() != "192.0.2.43/24" || h.mac.String() != "00:00:5e:00:53:01" {
		t.Errorf("the last one is %s at %s, and the first one %s", mac, ip, h.mac)
	}
	for _, args := range [][]string{{"--ip", "192.0.2.32/24", "--more", "255"}, {"--ip", "192.0.2.32/24", "--more", "-1"}, {"--dhcp-client", "--more", "1"}} {
		if _, err := parseHost(append([]string{"--mac", "00:00:5e:00:53:01"}, args...)); err == nil {
			t.Errorf("%q is accepted", args)
		}
	}
}

// What the hosts send has to be what the eye's own parsers make of it. Otherwise the
// end-to-end tests would test the lab.
func TestMDNSAnnouncement(t *testing.T) {
	t.Parallel()
	h := testHost(t, "--ip", "192.0.2.10/24", "--name", "printer", "--mdns", "_ipp._tcp:631:Front Desk Printer")
	b, err := h.mdnsRecords()
	if err != nil {
		t.Fatal(err)
	}
	m, err := mdns.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	all := mdns.Assemble(m.GetRecords())
	if len(all) != 1 || len(mdns.Hosts(m)) != 1 {
		t.Fatalf("it announces %d instances and %d hosts, want one of each: %v", len(all), len(mdns.Hosts(m)), m)
	}
	t.Logf("%+v at %+v", all[0], mdns.Hosts(m)[0])
}

func TestSSDPMessages(t *testing.T) {
	t.Parallel()
	const kind = "urn:schemas-upnp-org:device:MediaRenderer:1"
	h := testHost(t, "--ip", "192.0.2.11/24", "--ssdp", kind+":49152:Linux/6.1 UPnP/1.0 Example/1.0")
	for what, b := range map[string][]byte{
		"an answer":       h.ssdpMessage("HTTP/1.1 200 OK", "ST", "EXT:"),
		"an announcement": h.ssdpMessage("NOTIFY * HTTP/1.1", "NT", "HOST: 239.255.255.250:1900", "NTS: ssdp:alive"),
	} {
		e, err := ssdp.Parse(b)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if at, ok := ssdp.Addr(e); !ok || at != netip.MustParseAddr("192.0.2.11") || ssdp.Type(e) != kind || !ssdp.Announces(e) {
			t.Errorf("%s says %q at %v, want %s at 192.0.2.11", what, ssdp.Type(e), at, kind)
		}
	}
}

func TestDHCPMessages(t *testing.T) {
	t.Parallel()
	h := testHost(t, "--dhcp-client", "--name", "laptop")
	b, err := message(layers.DHCPOpRequest, 7, h.mac, netip.Addr{}, kind(layers.DHCPMsgTypeRequest),
		layers.NewDHCPOption(layers.DHCPOptRequestIP, []byte{192, 0, 2, 50}), layers.NewDHCPOption(layers.DHCPOptHostname, []byte(h.name)), asks)
	if err != nil {
		t.Fatal(err)
	}
	f, err := frame(h.mac, b)
	if err != nil {
		t.Fatal(err)
	}
	p, malformed, err := dhcp.ParseFrame(f)
	if err != nil || len(malformed) > 0 {
		t.Fatalf("the request is wrong: %v, %q", err, malformed)
	}
	e := p.GetDhcp()
	if e.GetType() != envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST || e.GetHostname() != "laptop" {
		t.Errorf("the request reads as %v", e)
	}
	if m, typ, ok := read(b); !ok || typ != layers.DHCPMsgTypeRequest || m.Xid != 7 {
		t.Errorf("the lab's own server reads it as %v, %v, %t", m, typ, ok)
	}
}

func TestHostFlags(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"--ip", "192.0.2.1"}, {"--ip", "192.0.2.1/24", "--mdns", "_ipp._tcp"}, {"--ip", "192.0.2.1/24", "--ssdp", "urn:x:none:label"}, {},
	} {
		if _, err := parseHost(append([]string{"--mac", "00:00:5e:00:53:01"}, args...)); err == nil {
			t.Errorf("%q is accepted", args)
		}
	}
	if h := testHost(t, "--ip", "192.0.2.1/24", "--vlan", "40"); h.iface != "vlan40" || h.ip.Addr() != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("the host is %+v", h)
	}
}

func TestWebPage(t *testing.T) {
	t.Parallel()
	page := webPage(testHost(t, "--ip", "192.0.2.1/24", "--web", "Tom & Jerry").web)
	for path, want := range map[string]int{"/": http.StatusOK, "/robots.txt": http.StatusNotFound} {
		w := httptest.NewRecorder()
		page.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		if w.Code != want || w.Header().Get("Server") == "" || strings.Contains(w.Body.String(), "<title>Tom &amp; Jerry</title>") != (path == "/") {
			t.Errorf("%s: %d, %v, %s", path, w.Code, w.Header(), w.Body)
		}
	}
}

func TestContacts(t *testing.T) {
	t.Parallel()
	a, b := netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("192.0.2.4")
	var c contacts
	if c.count(a) != 0 {
		t.Error("somebody was there before anybody was")
	}
	c.add(a)
	c.add(netip.AddrFrom16(a.As16())) // the same one, as Go also writes it
	c.add(b)
	if c.count(a) != 2 || c.count(b) != 1 {
		t.Errorf("counted %d and %d, want 2 and 1", c.count(a), c.count(b))
	}
}

func TestGuardStatus(t *testing.T) {
	t.Parallel()
	h := testHost(t, "--ip", "192.0.2.2/24", "--guard-status", t.TempDir())
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // once is enough
	if err := h.keepGuardStatus(ctx); err != nil {
		t.Fatal(err)
	}
	if s, err := status.Read(h.guard); err != nil || !s.Guards("vlan30") {
		t.Errorf("the eye reads the status %+v and gets %v", s, err)
	}
	h = testHost(t, "--ip", "192.0.2.18/24", "--guard-status", t.TempDir(), "--guard-lets", "192.0.2.16/28")
	if err := h.keepGuardStatus(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := status.Read(h.guard)
	if err != nil || !s.Reach.Lets(netip.MustParseAddr("192.0.2.20")) || s.Reach.Lets(netip.MustParseAddr("192.0.2.11")) {
		t.Errorf("a worker reads the status %+v and gets %v", s, err)
	}
}

func TestCDPAnnouncement(t *testing.T) {
	t.Parallel()
	h := testHost(t, "--ip", "192.0.2.3/24", "--more", "1", "--switches")
	frame := cdpFrame(h.mac, "core-1", "1/0/2", h.ip.Addr())
	if length := int(frame[12])<<8 | int(frame[13]); length != len(frame)-14 {
		t.Errorf("the frame says that it has %d bytes, and has %d", length, len(frame)-14)
	}
	event, malformed, err := lldpcdp.ParseCDP(frame[14+8:])
	if err != nil || len(malformed) > 0 {
		t.Fatalf("it can't be read: %v, %q", err, malformed)
	}
	s := event.GetSystem()
	if s.GetDeviceId() != "core-1" || s.GetPortId() != "1/0/2" || len(s.GetManagementIps()) != 1 || len(s.GetIps()) != 1 || len(s.GetCapabilities().GetCapabilities()) != 1 {
		t.Errorf("the switch says %v", s)
	}
}

// The eye's own poller reads both switches, before and after a host has moved.
func TestSwitchTables(t *testing.T) {
	t.Parallel()
	h := testHost(t, "--ip", "192.0.2.3/24", "--more", "1", "--switches")
	n := h.switches
	n.core.agent, n.access.agent = newAgent(), newAgent()
	const speaker = "00:0e:58:00:00:11"
	for i := range n.plugs {
		if n.plugs[i].host == "speaker" {
			n.plugs[i].macs = []string{speaker}
		}
	}
	n.tell()

	var mu sync.Mutex
	at := map[string]uint32{} // the bridge port that a switch has the speaker on
	complaints := []string{}
	p, err := snmp.NewPoller(snmp.Options{Together: true, Guard: func() error { return nil }, Report: func(r snmp.Result) {
		mu.Lock()
		defer mu.Unlock()
		header := r.Snapshot.GetHeader()
		name := header.GetTarget().GetDevice().GetInfrastructureDeviceId()
		if !header.GetComplete() {
			complaints = append(complaints, fmt.Sprint(name, header))
		}
		if header.GetMethod() == envelopev1.Method_METHOD_SNMP_FDB {
			at[name] = 0
			for _, row := range r.Snapshot.GetSnmpFdb().GetEntries() {
				if net.HardwareAddr(row.GetMac()).String() == speaker {
					at[name] = row.GetBridgePort()
				}
			}
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	var devices []snmp.Device
	for _, b := range []*box{n.core, n.access} {
		devices = append(devices, snmp.Device{ID: b.name, Address: b.agent.Serve(t), Credentials: snmp.Credentials{User: &snmp.User{
			Name: snmpUser, Auth: snmp.AuthSHA256, AuthPassphrase: snmp.NewSecret(snmpAuth), Priv: snmp.PrivAES128, PrivPassphrase: snmp.NewSecret(snmpPriv),
		}}})
	}
	if err := p.Apply(snmp.Config{Version: 1, Devices: devices}); err != nil {
		t.Fatal(err)
	}
	want := func(what string, core, access uint32) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			mu.Lock()
			ok := at["core-1"] == core && at["access-1"] == access
			mu.Unlock()
			if ok {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: the speaker is on %v, want %d and %d; what went wrong: %q", what, at, core, access, complaints)
			}
		}
	}
	want("at first", lagIndex, 2)
	if err := n.move("speaker", "core-1/1/0/9"); err != nil {
		t.Fatal(err)
	}
	for _, d := range devices {
		if _, _, err := p.PollNow(d.ID); err != nil {
			t.Fatal(err)
		}
	}
	want("after it has moved", 9, lagIndex)
	for _, bad := range []string{"core-1", "core-1/1/0/23", "core-2/1/0/1", "core-1/1/0/0"} {
		if err := n.move("speaker", bad); err == nil {
			t.Errorf("%s is a port", bad)
		}
	}
	if err := n.move("nobody", "core-1/1/0/9"); err == nil {
		t.Error("somebody who isn't there was moved")
	}
}

// The eye's own poller reads the router, and finds out whom it has met in the annex.
func TestRouterTables(t *testing.T) {
	t.Parallel()
	h := testHost(t, "--ip", "192.0.2.1/24", "--router-agent", "--annex", "198.51.100.1/24")
	for _, bad := range [][2]string{{"203.0.113.7", "00:00:5e:00:53:77"}, {"198.51.100.77", "x"}, {"", "00:00:5e:00:53:77"}} {
		if err := h.router.meet(bad[0], bad[1]); err == nil {
			t.Errorf("the router has met %q", bad)
		}
	}
	if err := h.router.meet("198.51.100.77", "00:00:5e:00:53:77"); err != nil {
		t.Fatal(err)
	}
	found := make(chan string, 100)
	p, err := snmp.NewPoller(snmp.Options{Together: true, Guard: func() error { return nil }, Report: func(r snmp.Result) {
		for _, a := range r.Snapshot.GetSnmpAddresses().GetAddresses() {
			ip, _ := netip.AddrFromSlice(a.GetIp())
			found <- fmt.Sprintf("its own: %s/%d", ip, a.GetPrefixLength())
		}
		for _, n := range r.Snapshot.GetSnmpNeighbors().GetEntries() {
			ip, _ := netip.AddrFromSlice(n.GetIp())
			found <- fmt.Sprintf("%s is %s", ip, net.HardwareAddr(n.GetMac()))
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	if err := p.Apply(snmp.Config{Version: 1, Devices: []snmp.Device{{ID: "router-1", Address: h.router.agent.Serve(t), Credentials: snmp.Credentials{User: &snmp.User{
		Name: snmpUser, Auth: snmp.AuthSHA256, AuthPassphrase: snmp.NewSecret(snmpAuth), Priv: snmp.PrivAES128, PrivPassphrase: snmp.NewSecret(snmpPriv),
	}}}}}); err != nil {
		t.Fatal(err)
	}
	missing := map[string]bool{"its own: 192.0.2.1/24": true, "its own: 198.51.100.1/24": true, "198.51.100.77 is 00:00:5e:00:53:77": true, "192.0.2.15 is 00:04:13:00:00:15": true}
	for timeout := time.After(20 * time.Second); len(missing) > 0; {
		select {
		case one := <-found:
			delete(missing, one)
		case <-timeout:
			t.Fatalf("the poller doesn't find %v", missing)
		}
	}
}

func TestRoutes(t *testing.T) {
	t.Parallel()
	h := testHost(t, "--ip", "192.0.2.2/24", "--route", "198.51.100.0/24,192.0.2.1")
	if h.routeTo.String() != "198.51.100.0/24" || h.routeVia.String() != "192.0.2.1" {
		t.Errorf("the route is to %s through %s", h.routeTo, h.routeVia)
	}
	for _, bad := range []string{"198.51.100.0/24", "x,192.0.2.1"} {
		if _, err := parseHost([]string{"--mac", "00:00:5e:00:53:01", "--ip", "192.0.2.2/24", "--route", bad}); err == nil {
			t.Errorf("%q is a route", bad)
		}
	}
}

// nobody is a dialer for services that take one connection.
type nobody struct{ probe.Dialer }

// The worker has to take what's on a port for what it's meant to be.
func TestServicesOnPorts(t *testing.T) {
	t.Parallel()
	for name, port := range map[string]uint16{"redis": 6379, "console": 23} {
		client, server := net.Pipe()
		go func() {
			defer func() { _ = server.Close() }()
			services[name](server)
		}()
		s := probe.New(nobody{}).TCP(t.Context(), client, netip.AddrPortFrom(netip.MustParseAddr("192.0.2.22"), port))
		switch name {
		case "redis":
			if s.GetProtocol() != "redis" || s.GetVersion() != "8.0.3" || s.GetAccess() != enrichv1.Access_ACCESS_OPEN {
				t.Errorf("redis is %v", s)
			}
		case "console":
			if !strings.HasPrefix(s.GetData(), "Lab console") {
				t.Errorf("the console is %v", s)
			}
		}
	}
	h := testHost(t, "--ip", "192.0.2.10/24")
	for _, q := range [][2]string{{"0", "redis"}, {"65536", "redis"}, {"ssh", "redis"}, {"6379", "oracle"}, {"6379", ""}} {
		if err := h.open(t.Context(), q[0], q[1]); err == nil {
			t.Errorf("port %q as %q is accepted", q[0], q[1])
		}
	}
}

func TestOpeningAPortTwice(t *testing.T) {
	t.Parallel()
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	h := &host{}
	for range 2 {
		if err := h.open(t.Context(), port, "console"); err != nil {
			t.Errorf("opening port %s: %v", port, err)
		}
	}
	if err := h.open(t.Context(), port, "nothing"); err == nil {
		t.Error("something that there isn't is behind a port")
	}
}

// The lab's simulated printer, UPS, and storage box agents must answer the eye's real single-device
// reader and produce the expected single.Measure lines.
func TestSingleAgents(t *testing.T) {
	t.Parallel()
	v3 := snmp.Credentials{User: &snmp.User{
		Name:           singleV3User,
		Auth:           snmp.AuthSHA256,
		AuthPassphrase: snmp.NewSecret(singleV3Auth),
		Priv:           snmp.PrivAES128,
		PrivPassphrase: snmp.NewSecret(singleV3Priv),
	}}
	v2 := snmp.Credentials{Community: snmp.NewSecret(singleV2Community)}
	read := func(sa *singleAgent, kind enrollv1.SingleDevice_Kind, creds snmp.Credentials) string {
		t.Helper()
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		go sa.agent.Answer(conn)
		addr := conn.LocalAddr().(*net.UDPAddr).AddrPort()
		rep, err := snmp.TestSingle(t.Context(), snmp.SingleTestOptions{
			Device: snmp.SingleDevice{Kind: kind, Address: addr, Credentials: creds},
			Guard:  func() error { return nil },
		})
		if err != nil || rep.Failure != nil {
			t.Fatalf("%s TestSingle failed: err=%v failure=%v", sa.kind, err, rep.Failure)
		}
		var lines []string
		for _, g := range rep.Groups {
			for _, l := range single.Measure(g) {
				lines = append(lines, l.Label+": "+l.Value)
			}
		}
		return strings.Join(lines, "; ")
	}

	prt, err := newSingleAgent("printer")
	if err != nil {
		t.Fatal(err)
	}
	if got := read(prt, enrollv1.SingleDevice_KIND_PRINTER, v3); !strings.Contains(got, "Black Toner: 42%") || !strings.Contains(got, "Impressions: 12,345") || !strings.Contains(got, "Serial number: LAB-PRT-001") {
		t.Errorf("printer lines = %q", got)
	}
	if err := prt.setMode("refilled"); err != nil {
		t.Fatal(err)
	}
	if got := read(prt, enrollv1.SingleDevice_KIND_PRINTER, v3); !strings.Contains(got, "Black Toner: 95%") {
		t.Errorf("refilled printer lines = %q", got)
	}

	ups, err := newSingleAgent("ups")
	if err != nil {
		t.Fatal(err)
	}
	if got := read(ups, enrollv1.SingleDevice_KIND_UPS, v3); !strings.Contains(got, "Power: On mains") || !strings.Contains(got, "Charge: 100%") {
		t.Errorf("mains ups lines = %q", got)
	}
	if err := ups.setMode("battery"); err != nil {
		t.Fatal(err)
	}
	if got := read(ups, enrollv1.SingleDevice_KIND_UPS, v3); !strings.Contains(got, "Power: On battery") || !strings.Contains(got, "Charge: 74%") {
		t.Errorf("battery ups lines = %q", got)
	}

	sto, err := newSingleAgent("storage")
	if err != nil {
		t.Fatal(err)
	}
	if got := read(sto, enrollv1.SingleDevice_KIND_STORAGE, v2); !strings.Contains(got, "/volume1: 45% full") || !strings.Contains(got, "Memory: 62% used") {
		t.Errorf("storage lines = %q", got)
	}
}
