//go:build integration && netns

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/jackc/pgx/v5"
	"github.com/mdlayher/packet"
	"github.com/miekg/dns"
	"github.com/nats-io/nats.go"
	"golang.org/x/sys/unix"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/fixtures"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// The soak runs one eye for a long time, on two VLANs where everything keeps changing, and
// checks that nothing in it grows. No tier runs it. To run it for 5 minutes:
//
//	task eye-runtime:soak
//
// PANOPTES_SOAK is how long it runs, such as 1h, and PANOPTES_SOAK_DIR a directory for the
// samples and the eye's log. They're written as it goes.
const (
	soakFor     = "PANOPTES_SOAK"
	soakDir     = "PANOPTES_SOAK_DIR"
	soakDefault = 5 * time.Minute
)

// A sample is what an eye uses at one moment.
type sample struct {
	at time.Duration
	vitals
	rss   uint64 // resident and not from a file, in bytes
	files int
	// db is the size of the outbox's file, and waiting how many messages the last heartbeat said
	// are in it.
	db      int64
	waiting uint64
}

func (s sample) String() string {
	return fmt.Sprintf("%8v  %4d goroutines  %6.1f MB heap  %6.1f MB resident  %3d files  %6.1f MB outbox file  %5d waiting",
		s.at.Round(time.Second), s.Goroutines, float64(s.Heap)/1e6, float64(s.rss)/1e6, s.files, float64(s.db)/1e6, s.waiting)
}

// outage is a time when the bus was away.
type outage struct {
	from, to time.Time
	// endpoint is whether the enrollment endpoint was away too.
	endpoint bool
}

// soak is the test while it runs.
type soak struct {
	*lab
	t       *testing.T
	eye     *process
	vitals  string // the file
	began   time.Time
	length  time.Duration
	out     io.Writer
	ports   []string // the switch ports of the real hosts
	samples []sample

	mu sync.Mutex
	// beats are the times of the heartbeats, and last is the latest one.
	beats   []time.Time
	last    *eyev1.Heartbeat
	outages []outage
	// unreadable is how many heartbeats made no sense.
	unreadable int
}

func (s *soak) say(format string, args ...any) {
	_, _ = fmt.Fprintf(s.out, "%8v  "+format+"\n", append([]any{time.Since(s.began).Round(time.Second)}, args...)...)
}

func TestSoakAnEye(t *testing.T) {
	if !enter(t) {
		return
	}
	length := soakDefault
	if v := os.Getenv(soakFor); v != "" {
		var err error
		if length, err = time.ParseDuration(v); err != nil {
			t.Fatalf("%s: %v", soakFor, err)
		}
	}
	dir := os.Getenv(soakDir)
	if dir == "" {
		dir = t.TempDir()
	}
	out, err := os.Create(filepath.Join(dir, "soak.log")) //nolint:gosec // whoever runs it chose the directory
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = out.Close() }()

	// Its JWT lives for a minute, so it's renewed all the time, and runs out in an outage.
	s := &soak{lab: newLab(t, enrolltest.Options{JWTTTL: time.Minute}), t: t, length: length, out: out, vitals: filepath.Join(t.TempDir(), "vitals")}
	s.startIngest(t)
	vlan30, vlan40 := s.addVLAN(30, "192.0.2.2/24"), s.addVLAN(40, "198.51.100.2/24")
	var want []string
	for n := range 12 {
		mac := fmt.Sprintf("00:00:5e:00:53:%02x", 0x10+n)
		if n < 8 {
			s.addHost(30, mac, fmt.Sprintf("192.0.2.%d/24", 10+n))
			want = append(want, fmt.Sprintf("192.0.2.%d", 10+n))
		} else {
			s.addHost(40, mac, fmt.Sprintf("198.51.100.%d/24", 10+n))
			want = append(want, fmt.Sprintf("198.51.100.%d", 10+n))
		}
		s.ports = append(s.ports, fmt.Sprintf("port%d", s.hosts))
	}
	s.setGuard(guards(vlan30, vlan40))
	s.enroll(newEye)
	s.addRange("office", "192.0.2.0/24", vlan30)
	s.addRange("lab", "198.51.100.0/24", vlan40)
	s.addSwitch("steady", "00:00:5e:00:53:05", "192.0.2.5")
	shaky := s.addSwitch("shaky", "00:00:5e:00:53:06", "192.0.2.6")
	s.nameHosts()
	s.often()
	s.hear()
	s.talk(30)
	untagged, _ := s.untagged()
	s.began = time.Now()
	// The cable is a veth pair, and the eye is to listen on its end too.
	s.eye = s.start("PANOPTES_LOG_LEVEL=info", vitalsFile+"="+s.vitals, "PANOPTES_ALLOW_CONTAINER_INTERFACES=1")
	t.Cleanup(func() { _ = os.WriteFile(filepath.Join(dir, "eye.log"), []byte(s.eye.text()), 0o600) })

	// What happens, how often and for how long. A short soak has as much of everything as a
	// long one, but closer together.
	// Each kind of event happens in a goroutine of its own, so each has its own chance too.
	random := func(kind uint64) *rand.Rand { return rand.New(rand.NewPCG(uint64(length), kind)) }
	hosts, configs, outages, faults := random(1), random(2), random(3), random(4)
	each := func(parts int) time.Duration { return max(length/time.Duration(parts), 20*time.Second) }
	events := []struct {
		every time.Duration
		next  time.Time
		do    func()
	}{
		{every: 5 * time.Second, do: s.sample},
		{every: 10 * time.Second, do: func() { s.switchHost(hosts) }},
		{every: each(60), do: func() { s.changeConfig(configs, vlan40) }},
		{every: each(8), do: func() { s.outage(outages, each(8)/3) }},
		{every: each(6), do: s.failGuard},
		{every: 15 * time.Second, do: s.collectNow},
		{every: 8 * time.Second, do: func() { s.shake(faults, shaky) }},
		{every: 25 * time.Second, do: s.testSwitches},
		{every: 10 * time.Second, do: func() {
			for _, frame := range untaggedFrames(net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 0x77}) {
				untagged(frame)
			}
		}},
	}
	for i := range events {
		events[i].next = s.began.Add(events[i].every)
	}
	var background sync.WaitGroup
	for _, e := range events {
		background.Go(func() {
			for at := e.next; at.Before(s.began.Add(length)); at = at.Add(e.every) {
				for time.Until(at) > 0 && !t.Failed() {
					time.Sleep(min(time.Until(at), time.Second))
				}
				if t.Failed() {
					return // it can't be put right any more
				}
				e.do()
			}
		})
	}
	background.Wait()

	if t.Failed() {
		return
	}

	// Then it gets quiet, and everything has to come together.
	s.say("calm")
	for _, port := range s.ports {
		s.switchNS.Run(t, "ip", "link", "set", port, "up")
	}
	shaky.SetFaults()
	s.write(`UPDATE infrastructure_devices SET poller_eye_id = '` + s.id + `'`)
	asked := time.Time{}
	eventually(t, 3*time.Minute, "every host is in the inventory", func() bool {
		if time.Since(asked) > 10*time.Second { // or it could take until the next sweep
			s.collectNow()
			asked = time.Now()
		}
		have := s.inventory(t)
		return !slices.ContainsFunc(want, func(ip string) bool {
			return !slices.ContainsFunc(have, func(row string) bool { return strings.HasPrefix(row, ip+" ") })
		})
	})
	eventually(t, time.Minute, "the outbox is empty", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.last.GetOutbox().GetMessages() < 50 && s.last.GetActivity() == collecting
	})
	eventually(t, 2*time.Minute, "both switches are read", func() bool {
		if time.Since(asked) > 10*time.Second { // the shaky one may have been given a rest
			s.collectNow()
			asked = time.Now()
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		fine := 0
		for _, c := range s.last.GetCollectors() {
			if c.GetOnDevice() && c.GetMethod() == envelopev1.Method_METHOD_SNMP_SYSTEM && c.GetState() == eyev1.CollectorState_COLLECTOR_STATE_OK {
				fine++
			}
		}
		return fine == 2
	})
	s.say("every host is there, both switches are read, and nothing waits")
	s.judge()
	s.eye.stop()
}

// often has everything run once a minute, which is as often as it gets.
func (s *soak) often() {
	s.t.Helper()
	s.write(`UPDATE ranges SET ipv6_probe_every = '1 minute', neighbor_table_every = '1 minute', ask_every = '1 minute', resolvers = '{127.0.0.1}'`)
}

// write changes the settings, and tells the eye.
func (s *soak) write(sql string) {
	s.t.Helper()
	s.Tx(s.t, func(tx pgx.Tx) error {
		if _, err := tx.Exec(s.t.Context(), sql); err != nil {
			return err
		}
		_, err := s.Configs.Write(s.t.Context(), tx, "acme", s.id, 0)
		return err
	})
}

// addSwitch puts a simulated switch on VLAN 30, which the eye reads once a minute.
func (s *soak) addSwitch(id, mac, address string) *snmptest.Agent {
	s.t.Helper()
	walk, err := fixtures.Read("snmp-decoders/access-switch/default.walk")
	if err != nil {
		s.t.Fatal(err)
	}
	view, err := snmptest.ParseWalk(bytes.NewReader(walk))
	if err != nil {
		s.t.Fatal(err)
	}
	const auth, priv = "a made-up passphrase", "another made-up one"
	agent := snmptest.New(s.t, snmptest.Options{
		Users:    []snmptest.User{{Name: "reader", Auth: snmptest.SHA256, AuthPassphrase: auth, Priv: snmptest.AES128, PrivPassphrase: priv}},
		Contexts: map[string]*snmptest.View{"": view},
	})
	s.addHost(30, mac, address+"/24").Do(s.t, func() { agent.ServeAt(s.t, netip.AddrPortFrom(netip.MustParseAddr(address), 1161)) })
	sealed, err := server.NewDeviceSecrets(enrolltest.Secrets(s.t)).SealCredentials(&enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_User{User: &enrollv1.SnmpUser{
		Name:         "reader",
		AuthProtocol: enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA256, AuthPassphrase: auth,
		PrivProtocol: enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES128, PrivPassphrase: priv,
	}}}, "acme", id)
	if err != nil {
		s.t.Fatal(err)
	}
	s.Tx(s.t, func(tx pgx.Tx) error {
		if _, err := tx.Exec(s.t.Context(), `
			INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
			VALUES ('acme', $1, $1, $2, 'hq', 'home', $3)`, id, address, s.id); err != nil {
			return err
		}
		_, err := tx.Exec(s.t.Context(), `
			INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, port, credentials, version, username, topology_every, fdb_every, neighbors_every)
			VALUES ('acme', $1, 1161, $2, 'v3', 'reader', '1 minute', '1 minute', '1 minute')`, id, sealed)
		return err
	})
	return agent
}

// shake has a switch misbehave in another way, or in none.
func (s *soak) shake(r *rand.Rand, agent *snmptest.Agent) {
	switch r.IntN(6) {
	case 0:
		agent.SetFaults(snmptest.Silence())
	case 1:
		agent.SetFaults(snmptest.Lossy(4))
	case 2:
		agent.SetFaults(snmptest.Slow(300 * time.Millisecond))
	case 3:
		agent.SetFaults(snmptest.Garbled())
	case 4:
		agent.Reboot()
	default:
		agent.SetFaults()
	}
}

// testSwitches does what an admin's click does.
func (s *soak) testSwitches() {
	ctx, cancel := context.WithTimeout(s.t.Context(), 30*time.Second)
	defer cancel()
	for _, id := range []string{"steady", "shaky"} {
		// It isn't there during an outage, and doesn't always have both.
		_, _ = bus.Send(ctx, s.API, "acme", s.id, &eyev1.Command{Command: &eyev1.Command_TestDevice{TestDevice: &eyev1.TestDevice{InfrastructureDeviceId: id}}})
	}
}

// nameHosts runs a DNS server that knows the names of some addresses.
func (s *soak) nameHosts() {
	s.t.Helper()
	conn, err := (&net.ListenConfig{}).ListenPacket(s.t.Context(), "udp", "127.0.0.1:53")
	if err != nil {
		s.t.Fatal(err)
	}
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		name := q.Question[0].Name
		if last, _, _ := strings.Cut(name, "."); len(last)%2 == 0 {
			m.SetReply(q)
			m.Answer = []dns.RR{&dns.PTR{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60}, Ptr: "host-" + last + ".example."}}
		} else {
			m.SetRcode(q, dns.RcodeNameError)
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = server.ActivateAndServe() }()
	s.t.Cleanup(func() { _ = server.Shutdown() })
}

// hear notes the eye's heartbeats.
func (s *soak) hear() {
	s.t.Helper()
	nc := s.NATS.Admin(s.t)
	if _, err := nc.Subscribe(bus.Heartbeats, func(m *nats.Msg) {
		h, err := bus.OpenHeartbeat(m.Subject, m.Data)
		s.mu.Lock()
		defer s.mu.Unlock()
		if err != nil {
			s.unreadable++
			return
		}
		s.beats, s.last = append(s.beats, time.Now()), h.Heartbeat
	}); err != nil {
		s.t.Fatal(err)
	}
	if err := nc.Flush(); err != nil {
		s.t.Fatal(err)
	}
}

func (s *soak) sample() {
	now := sample{at: time.Since(s.began)}
	b, err := os.ReadFile(s.vitals)
	if err == nil {
		err = json.Unmarshal(b, &now.vitals)
	}
	proc := fmt.Sprintf("/proc/%d/", s.eye.cmd.Process.Pid)
	files, filesErr := os.ReadDir(proc + "fd")
	about, statusErr := os.ReadFile(proc + "status")
	if err != nil || filesErr != nil || statusErr != nil {
		s.t.Errorf("sampling the eye: %v, %v, %v; has it ended?", err, filesErr, statusErr)
		return
	}
	now.files = len(files)
	for line := range strings.Lines(string(about)) {
		if f := strings.Fields(line); len(f) == 3 && f[0] == "RssAnon:" {
			kb, _ := strconv.ParseUint(f[1], 10, 64)
			now.rss = kb << 10
		}
	}
	if info, err := os.Stat(filepath.Join(s.stateDir, "outbox.db")); err == nil {
		now.db = info.Size()
	}
	s.mu.Lock()
	now.waiting = s.last.GetOutbox().GetMessages()
	s.mu.Unlock()
	s.samples = append(s.samples, now)
	if len(s.samples)%6 == 0 {
		_, _ = fmt.Fprintln(s.out, now)
	}
}

// switchHost has a host leave, or come back.
func (s *soak) switchHost(r *rand.Rand) {
	port, state := s.ports[r.IntN(len(s.ports))], []string{"up", "down"}[r.IntN(2)]
	s.switchNS.Run(s.t, "ip", "link", "set", port, state)
}

// changeConfig changes something that an admin would.
func (s *soak) changeConfig(r *rand.Rand, vlan40 string) {
	changes := []string{
		`UPDATE ranges SET sweep_every = '2 minutes' WHERE range_id = 'office'`,
		`UPDATE ranges SET sweep_every = '1 minute' WHERE range_id = 'office'`,
		`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x', '192.0.2.200/29') ON CONFLICT DO NOTHING`,
		`DELETE FROM exclusions`,
		`UPDATE ranges SET listen = '{arp,mdns}' WHERE range_id = 'lab'`,
		`UPDATE ranges SET listen = '{arp,dhcp,dhcpv6,mdns,ssdp,netbios,ndp}' WHERE range_id = 'lab'`,
		`DELETE FROM ranges WHERE range_id = 'extra'`,
		`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface)
			SELECT 'acme', 'extra', 'hq', 'home', eye_id, 'attached', '2001:db8:40::/64', '` + vlan40 + `' FROM ranges WHERE range_id = 'lab' ON CONFLICT DO NOTHING`,
		`UPDATE infrastructure_devices SET poller_eye_id = NULL WHERE infrastructure_device_id = 'shaky'`,
		`UPDATE infrastructure_devices SET poller_eye_id = '` + s.id + `'`,
		`UPDATE infrastructure_snmp SET fdb_every = '2 minutes' WHERE infrastructure_device_id = 'steady'`,
		`UPDATE infrastructure_snmp SET fdb_every = '1 minute' WHERE infrastructure_device_id = 'steady'`,
	}
	change := changes[r.IntN(len(changes))]
	s.write(change)
	s.say("config: %.60s", change)
}

// outage takes the bus away for a while, and every other time the enrollment endpoint too.
func (s *soak) outage(r *rand.Rand, longest time.Duration) {
	d := 5*time.Second + time.Duration(r.Int64N(int64(min(longest, 100*time.Second))))
	endpoint := r.IntN(2) == 0
	s.say("outage for %v, endpoint too: %v", d.Round(time.Second), endpoint)
	from := time.Now()
	if endpoint {
		s.SetEndpoint(false)
	}
	s.NATS.Stop()
	time.Sleep(d)
	s.NATS.Restart(s.t)
	s.SetEndpoint(true)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.outages = append(s.outages, outage{from, time.Now(), endpoint})
}

func (s *soak) failGuard() {
	good := *guards("vlan30", "vlan40")
	s.say("the guard fails")
	s.setGuard(&status.Status{State: status.Failed, Problem: "for a while"})
	time.Sleep(5 * time.Second)
	s.setGuard(&good)
}

func (s *soak) collectNow() {
	// It isn't there during an outage.
	_, _ = bus.Send(s.t.Context(), s.API, "acme", s.id, &eyev1.Command{Command: &eyev1.Command_CollectNow{CollectNow: &eyev1.CollectNow{}}})
}

// talk has many made-up hosts on a VLAN say something, about 20 times a second. Some of them
// are never heard again.
func (s *soak) talk(vlan int) {
	s.t.Helper()
	s.switchNS.Run(s.t, "ip", "link", "add", "talk0", "type", "veth", "peer", "name", "talk1")
	s.switchNS.Run(s.t, "ip", "link", "set", "talk1", "master", fmt.Sprintf("br%d", vlan))
	s.switchNS.Run(s.t, "ip", "link", "set", "talk1", "up")
	s.switchNS.Run(s.t, "ip", "link", "set", "talk0", "up")
	var conn *packet.Conn
	s.switchNS.Do(s.t, func() {
		link, err := net.InterfaceByName("talk0")
		if err == nil {
			conn, err = packet.Listen(link, packet.Raw, unix.ETH_P_ALL, nil)
		}
		if err != nil {
			s.t.Fatal(err)
		}
	})
	stop := make(chan struct{})
	var talking sync.WaitGroup
	talking.Go(func() {
		r := rand.New(rand.NewPCG(1, 2))
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
			}
			frame := someFrame(r)
			_, _ = conn.WriteTo(frame, &packet.Addr{HardwareAddr: net.HardwareAddr(frame[:6])})
		}
	})
	s.t.Cleanup(func() { close(stop); talking.Wait(); _ = conn.Close() })
}

// someFrame makes something up that a host would say.
func someFrame(r *rand.Rand) []byte {
	host := r.IntN(100)
	mac := net.HardwareAddr{0, 0, 0x5e, 0, 0x54, byte(host)}
	ip := net.IP{192, 0, 2, byte(100 + host)}
	eth := &layers.Ethernet{SrcMAC: mac, DstMAC: layers.EthernetBroadcast, EthernetType: layers.EthernetTypeARP}
	udp := func(group net.IP, port uint16, payload []byte) []byte {
		eth.DstMAC, eth.EthernetType = net.HardwareAddr{1, 0, 0x5e, group[1] & 0x7f, group[2], group[3]}, layers.EthernetTypeIPv4
		v4 := &layers.IPv4{Version: 4, TTL: 255, Protocol: layers.IPProtocolUDP, SrcIP: ip, DstIP: group}
		l4 := &layers.UDP{SrcPort: layers.UDPPort(port), DstPort: layers.UDPPort(port)}
		_ = l4.SetNetworkLayerForChecksum(v4)
		return serialize(eth, v4, l4, gopacket.Payload(payload))
	}
	switch n := r.IntN(20); {
	case n < 5: // a service, of which some change their address
		name := fmt.Sprintf("Printer %d._ipp._tcp.local.", host)
		target := fmt.Sprintf("printer-%d.local.", host)
		m := &dns.Msg{MsgHdr: dns.MsgHdr{Response: true, Authoritative: true}, Compress: true, Answer: []dns.RR{
			&dns.PTR{Hdr: dns.RR_Header{Name: "_ipp._tcp.local.", Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 120}, Ptr: strings.ReplaceAll(name, " ", `\ `)},
			&dns.SRV{Hdr: dns.RR_Header{Name: strings.ReplaceAll(name, " ", `\ `), Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: 120}, Port: 631, Target: target},
			&dns.A{Hdr: dns.RR_Header{Name: target, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120}, A: ip},
		}}
		b, err := m.Pack()
		if err != nil {
			return nil
		}
		return udp(net.IP{224, 0, 0, 251}, 5353, b)
	case n < 9:
		return udp(net.IP{239, 255, 255, 250}, 1900, fmt.Appendf(nil, "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nCACHE-CONTROL: max-age=1800\r\n"+
			"LOCATION: http://%v:80/desc.xml\r\nNT: upnp:rootdevice\r\nNTS: ssdp:alive\r\nUSN: uuid:00000000-0000-0000-0000-%012d::upnp:rootdevice\r\n\r\n", ip, host))
	case n < 10: // an IPv6 address that nobody has used before, as privacy addresses are
		from := net.ParseIP("2001:db8:30::")
		for i := 8; i < 16; i++ {
			from[i] = byte(r.IntN(256))
		}
		eth.DstMAC, eth.EthernetType = net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}, layers.EthernetTypeIPv6
		v6 := &layers.IPv6{Version: 6, HopLimit: 255, NextHeader: layers.IPProtocolICMPv6, SrcIP: from, DstIP: net.ParseIP("ff02::1")}
		icmp := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeNeighborAdvertisement, 0)}
		_ = icmp.SetNetworkLayerForChecksum(v6)
		return serialize(eth, v6, icmp, &layers.ICMPv6NeighborAdvertisement{
			Flags: 0x20, TargetAddress: from, Options: layers.ICMPv6Options{{Type: layers.ICMPv6OptTargetAddress, Data: mac}},
		})
	}
	if r.IntN(50) == 0 {
		mac[3], mac[4], mac[5] = byte(r.IntN(256)), byte(r.IntN(256)), byte(r.IntN(256)) // another host has the address now
	}
	return serialize(eth, &layers.ARP{
		AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4, Operation: layers.ARPRequest,
		SourceHwAddress: mac, SourceProtAddress: ip.To4(), DstHwAddress: make([]byte, 6), DstProtAddress: ip.To4(),
	})
}

func serialize(all ...gopacket.SerializableLayer) []byte {
	b := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, all...); err != nil {
		panic(err)
	}
	return b.Bytes()
}

// judge compares the start with the end, once the eye had settled.
func (s *soak) judge() {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	// While something runs, it takes more of everything. What's left in the quiet moments between
	// is what would grow.
	quiet := func(part []sample, of func(sample) float64) float64 {
		var all []float64
		for _, one := range part {
			all = append(all, of(one))
		}
		slices.Sort(all)
		return all[len(all)/5]
	}
	n := len(s.samples)
	if n < 25 {
		s.t.Fatalf("%d samples are too few to say anything", n)
	}
	early, late := s.samples[n/5:2*n/5], s.samples[4*n/5:]
	for _, c := range []struct {
		what string
		of   func(sample) float64
		// It may grow by this factor, and by this much on top.
		factor, plus float64
	}{
		{"goroutines", func(s sample) float64 { return float64(s.Goroutines) }, 1, 10},
		{"open files", func(s sample) float64 { return float64(s.files) }, 1, 4},
		{"MB of heap", func(s sample) float64 { return float64(s.Heap) / 1e6 }, 1.1, 3},
		{"MB of memory", func(s sample) float64 { return float64(s.rss) / 1e6 }, 1.2, 15},
	} {
		before, after := quiet(early, c.of), quiet(late, c.of)
		s.say("%s: %.1f early, %.1f late", c.what, before, after)
		if after > before*c.factor+c.plus {
			s.t.Errorf("it had %.1f %s early on, and %.1f at the end", before, c.what, after)
		}
	}
	if db := s.samples[n-1].db; db > 64<<20 {
		s.t.Errorf("the outbox's file has grown to %d MB", db>>20)
	}

	// Heartbeats come every 30 seconds at least, unless the bus is away. If its JWT ran out
	// meanwhile, the eye needs the endpoint first, and it can be a minute until it tries that
	// again.
	const slack, renewal = 5 * time.Second, time.Minute
	longest := time.Duration(0)
	for i := 1; i < len(s.beats); i++ {
		from, to, allowed := s.beats[i-1], s.beats[i], bus.HeartbeatInterval+slack
		for _, o := range s.outages {
			if o.from.Before(to) && o.to.After(from) {
				from = o.to // what counts is how soon it's back
				if o.endpoint {
					allowed = renewal + slack
				}
			}
		}
		longest = max(longest, to.Sub(from))
		if gap := to.Sub(from); gap > allowed {
			s.t.Errorf("there were %v between two heartbeats, %v after the start; at most %v would be right", gap, from.Sub(s.began).Round(time.Second), allowed)
		}
	}
	s.say("%d heartbeats, with at most %v between two", len(s.beats), longest)
	if s.unreadable > 0 {
		s.t.Errorf("%d heartbeats couldn't be read", s.unreadable)
	}
	if lost := s.last.GetOutbox().GetDropped(); lost > 0 {
		s.t.Errorf("it has lost %d messages", lost)
	}
	var gaps int
	if err := s.DB.App.QueryRow(s.t.Context(), `SELECT count(*) FROM collection_gaps`).Scan(&gaps); err != nil || gaps > 0 {
		s.t.Errorf("ingest has heard of %d gaps, and the error is %v", gaps, err)
	}
	renewed := strings.Count(s.eye.text(), "renewed the JWT")
	s.say("%d renewals of the JWT", renewed)
	// A third of a minute apart, and once more whenever the bus is back.
	if most := int(s.length/(20*time.Second)) + 3*len(s.outages) + 10; renewed > most {
		s.t.Errorf("it renewed its JWT %d times, and %d would have been enough", renewed, most)
	}
	for _, ip := range []netip.Addr{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.2")} {
		if slices.ContainsFunc(s.inventory(s.t), func(row string) bool { return strings.HasPrefix(row, ip.String()+" ") }) {
			s.t.Errorf("the eye found itself, at %v", ip)
		}
	}
}
