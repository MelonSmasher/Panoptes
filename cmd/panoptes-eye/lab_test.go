//go:build integration && netns

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/jackc/pgx/v5"
	"github.com/mdlayher/packet"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
	"github.com/melonsmasher/panoptes/internal/netnstest"
	"github.com/melonsmasher/panoptes/internal/relay"
)

const (
	// pgSocket has the path of a socket that leads to the database, for the process in the
	// namespace.
	pgSocket = "PANOPTES_TEST_PG_SOCKET"
	pgURL    = "PANOPTES_TEST_PG"
)

// enter moves the test into a network namespace of its own, like netnstest.Enter. The test
// database is still reachable from there, through a Unix socket.
func enter(t *testing.T) bool {
	t.Helper()
	outside.Do(func() { shareDatabase(t) })
	if !netnstest.Enter(t) {
		return false
	}
	netnstest.Run(t, "ip", "link", "set", "lo", "up")
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go forward(ln, "unix", os.Getenv(pgSocket))
	database, err := url.Parse(os.Getenv(pgURL))
	if err != nil {
		t.Fatal(err)
	}
	database.Host = ln.Addr().String()
	t.Setenv(pgURL, database.String())
	return true
}

var outside sync.Once

// shareDatabase makes the database reachable from other namespaces, for as long as this
// process runs. The processes inside them find the socket in their environment.
func shareDatabase(t *testing.T) {
	t.Helper()
	if os.Getenv(pgSocket) != "" {
		return // this is one of them
	}
	database, err := url.Parse(os.Getenv(pgURL))
	if err != nil || database.Host == "" {
		t.Fatalf("%s isn't set to the test database", pgURL)
	}
	dir, err := os.MkdirTemp("", "pg") // the test's own directory has too long a name
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "s")
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	atExit = func() {
		_ = ln.Close()
		_ = os.RemoveAll(dir)
	}
	go forward(ln, "tcp", database.Host)
	if err := os.Setenv(pgSocket, socket); err != nil { //nolint:usetesting // it's for all of the tests
		t.Fatal(err)
	}
}

// forward passes connections on until the listener is closed.
func forward(ln net.Listener, network, address string) {
	for {
		in, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = in.Close() }()
			var dialer net.Dialer
			out, err := dialer.DialContext(context.Background(), network, address)
			if err != nil {
				return
			}
			defer func() { _ = out.Close() }()
			go func() {
				_, _ = io.Copy(out, in)
				_ = out.Close()
			}()
			_, _ = io.Copy(in, out)
		}()
	}
}

// lab is an installation, and an eye host with VLANs on its port trunk0. The other end of
// that is a switch with hosts on it. Everything but the packets of the hosts is real.
type lab struct {
	*enrolltest.Installation
	t testing.TB

	eyeNS, switchNS *netnstest.NS
	hosts           int

	stateDir, guardDir string
	id                 string // the eye's
	ingesting          bool   // ingest reads the observations

	mu    sync.Mutex
	guard *status.Status // what the guard says every second, or nil if it says nothing
	late  time.Duration  // how long ago it says that its last check was
}

func newLab(t *testing.T, opts enrolltest.Options) *lab {
	t.Helper()
	l := &lab{
		Installation: enrolltest.Start(t, opts), t: t, eyeNS: netnstest.Current(t), switchNS: netnstest.New(t),
		stateDir: filepath.Join(t.TempDir(), "state"), guardDir: t.TempDir(),
	}
	netnstest.Join(t, l.eyeNS, "trunk0", l.switchNS, "trunk1")
	js, err := jetstream.New(l.NATS.Admin(t))
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "the relay makes the streams", func() bool {
		_, err := js.Consumer(t.Context(), relay.StreamObservations, relay.ConsumerIngest)
		return err == nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	var checking sync.WaitGroup
	checking.Go(func() {
		for ctx.Err() == nil {
			l.checkGuard()
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
		}
	})
	t.Cleanup(func() { cancel(); checking.Wait() })
	return l
}

// checkGuard does what hostguard does after a check.
func (l *lab) checkGuard() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.guard == nil {
		return
	}
	now, err := status.Now()
	if err != nil {
		l.t.Error(err)
		return
	}
	now.Uptime -= l.late
	s := *l.guard
	s.Checked = now
	if err := status.Write(l.guardDir, s); err != nil {
		l.t.Error(err)
	}
}

// setGuard changes what the guard says, with immediate effect.
func (l *lab) setGuard(s *status.Status) { l.setLateGuard(s, 0) }

// setLateGuard has the guard say that its last check was some time ago, like one that has
// stopped.
func (l *lab) setLateGuard(s *status.Status, late time.Duration) {
	l.mu.Lock()
	l.guard, l.late = s, late
	l.mu.Unlock()
	l.checkGuard()
}

func guards(vlans ...string) *status.Status {
	return &status.Status{State: status.OK, RuleSet: "abc", VLANs: vlans}
}

// addVLAN gives the eye host an interface on a VLAN, and the switch a bridge for its hosts.
func (l *lab) addVLAN(n int, cidr string) (name string) {
	l.t.Helper()
	name, id := fmt.Sprintf("vlan%d", n), fmt.Sprint(n)
	l.eyeNS.Run(l.t, "ip", "link", "add", "link", "trunk0", "name", name, "type", "vlan", "id", id)
	l.eyeNS.AddAddr(l.t, name, cidr)
	l.eyeNS.Run(l.t, "ip", "link", "set", name, "up")
	l.switchNS.Run(l.t, "ip", "link", "add", "link", "trunk1", "name", name, "type", "vlan", "id", id)
	l.switchNS.Run(l.t, "ip", "link", "add", "br"+id, "type", "bridge")
	l.switchNS.Run(l.t, "ip", "link", "set", name, "master", "br"+id)
	l.switchNS.Run(l.t, "ip", "link", "set", name, "up")
	l.switchNS.Run(l.t, "ip", "link", "set", "br"+id, "up")
	return name
}

// addHost connects a host to a VLAN. The kernel answers for it.
func (l *lab) addHost(vlan int, mac, cidr string) *netnstest.NS {
	l.t.Helper()
	l.hosts++
	port, host := fmt.Sprintf("port%d", l.hosts), netnstest.New(l.t)
	netnstest.Join(l.t, l.switchNS, port, host, "eth0")
	host.Run(l.t, "ip", "link", "set", "eth0", "down")
	host.Run(l.t, "ip", "link", "set", "eth0", "address", mac)
	host.Run(l.t, "ip", "link", "set", "eth0", "up")
	host.AddAddr(l.t, "eth0", cidr)
	l.switchNS.Run(l.t, "ip", "link", "set", port, "master", fmt.Sprintf("br%d", vlan))
	return host
}

// tap counts the frames that the eye host sends on a VLAN, but for those that every Linux
// host with IPv6 sends by itself.
func (l *lab) tap(vlan string) (count func() int) {
	l.t.Helper()
	return l.tapFor(vlan, func([]byte) bool { return true })
}

// questions counts the ARP requests on a VLAN for the addresses in a network.
func (l *lab) questions(vlan, network string) (count func() int) {
	l.t.Helper()
	in := netip.MustParsePrefix(network)
	return l.tapFor(vlan, func(arp []byte) bool {
		if len(arp) < 28 || binary.BigEndian.Uint16(arp[6:]) != 1 {
			return false
		}
		return in.Contains(netip.AddrFrom4([4]byte(arp[24:28])))
	})
}

// tapFor counts the ARP packets on a VLAN that match.
func (l *lab) tapFor(vlan string, match func(arp []byte) bool) (count func() int) {
	l.t.Helper()
	var conn *packet.Conn
	l.switchNS.Do(l.t, func() {
		link, err := net.InterfaceByName(vlan)
		if err == nil {
			conn, err = packet.Listen(link, packet.Raw, syscall.ETH_P_ALL, nil)
		}
		if err != nil {
			l.t.Fatal(err)
		}
	})
	var mu sync.Mutex
	n := 0
	go func() {
		buf := make([]byte, 64<<10)
		for {
			size, _, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if size > 14 && bytes.Equal(buf[12:14], []byte{0x08, 0x06}) && match(buf[14:size]) {
				mu.Lock()
				n++
				mu.Unlock()
			}
		}
	}()
	l.t.Cleanup(func() { _ = conn.Close() })
	return func() int {
		mu.Lock()
		defer mu.Unlock()
		return n
	}
}

// untagged returns a way to put frames without a VLAN tag on the eye's port, and one to see
// those that the eye's host has sent there.
func (l *lab) untagged() (send func([]byte), sent func() [][]byte) {
	l.t.Helper()
	filter, err := bpf.Assemble([]bpf.Instruction{
		bpf.LoadExtension{Num: bpf.ExtVLANTagPresent},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0, SkipFalse: 3},
		bpf.LoadExtension{Num: bpf.ExtType},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: unix.PACKET_OUTGOING, SkipTrue: 1}, // the test's own
		bpf.RetConstant{Val: 1 << 16},
		bpf.RetConstant{Val: 0},
	})
	if err != nil {
		l.t.Fatal(err)
	}
	var conn *packet.Conn
	l.switchNS.Do(l.t, func() {
		link, err := net.InterfaceByName("trunk1")
		if err == nil {
			conn, err = packet.Listen(link, packet.Raw, syscall.ETH_P_ALL, &packet.Config{Filter: filter})
		}
		if err != nil {
			l.t.Fatal(err)
		}
	})
	l.t.Cleanup(func() { _ = conn.Close() })
	var mu sync.Mutex
	var frames [][]byte
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, _, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			mu.Lock()
			frames = append(frames, bytes.Clone(buf[:n]))
			mu.Unlock()
		}
	}()
	send = func(frame []byte) {
		l.t.Helper()
		if _, err := conn.WriteTo(frame, &packet.Addr{HardwareAddr: net.HardwareAddr(frame[:6])}); err != nil {
			l.t.Error(err)
		}
	}
	sent = func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(frames)
	}
	return send, sent
}

// untaggedFrames are frames that a host could send on a port without a tag. LLDP and CDP come
// last.
func untaggedFrames(from net.HardwareAddr) [][]byte {
	ip, own := net.IP{192, 0, 2, 77}, net.ParseIP("fe80::77")
	frame := func(to net.HardwareAddr, kind layers.EthernetType, rest ...gopacket.SerializableLayer) []byte {
		b := gopacket.NewSerializeBuffer()
		all := append([]gopacket.SerializableLayer{&layers.Ethernet{SrcMAC: from, DstMAC: to, EthernetType: kind}}, rest...)
		if err := gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, all...); err != nil {
			panic(err)
		}
		return bytes.Clone(b.Bytes())
	}
	udp := func(to net.HardwareAddr, group net.IP, port layers.UDPPort, payload string) []byte {
		v4 := &layers.IPv4{Version: 4, TTL: 255, Protocol: layers.IPProtocolUDP, SrcIP: ip, DstIP: group}
		l4 := &layers.UDP{SrcPort: port, DstPort: port}
		_ = l4.SetNetworkLayerForChecksum(v4)
		return frame(to, layers.EthernetTypeIPv4, v4, l4, gopacket.Payload(payload))
	}
	v6 := &layers.IPv6{Version: 6, HopLimit: 255, NextHeader: layers.IPProtocolICMPv6, SrcIP: own, DstIP: net.ParseIP("ff02::1")}
	icmp := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeNeighborAdvertisement, 0)}
	_ = icmp.SetNetworkLayerForChecksum(v6)
	lldp := []byte{0x02, 0x07, 0x04, 0, 0, 0x5e, 0, 0x53, 0x77, 0x04, 0x05, 0x05, 'g', 'e', '/', '7', 0x06, 0x02, 0x00, 0x78, 0x00, 0x00}
	cdp := []byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00, 0x02, 0xb4, 0, 0, 0x00, 0x01, 0x00, 0x0a, 's', 'w', 'i', 't', 'c', 'h'}
	return [][]byte{
		frame(layers.EthernetBroadcast, layers.EthernetTypeARP, &layers.ARP{
			AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4, Operation: layers.ARPRequest,
			SourceHwAddress: from, SourceProtAddress: ip, DstHwAddress: make([]byte, 6), DstProtAddress: ip,
		}),
		udp(net.HardwareAddr{1, 0, 0x5e, 0, 0, 0xfb}, net.IP{224, 0, 0, 251}, 5353, "\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04_ipp\x04_tcp\x05local\x00\x00\x0c\x00\x01"),
		udp(net.HardwareAddr{1, 0, 0x5e, 0x7f, 0xff, 0xfa}, net.IP{239, 255, 255, 250}, 1900,
			"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\nNTS: ssdp:byebye\r\nUSN: uuid:1::upnp:rootdevice\r\n\r\n"),
		frame(net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}, layers.EthernetTypeIPv6, v6, icmp, &layers.ICMPv6NeighborAdvertisement{
			Flags: 0x20, TargetAddress: own, Options: layers.ICMPv6Options{{Type: layers.ICMPv6OptTargetAddress, Data: from}},
		}),
		frame(net.HardwareAddr{0x01, 0x80, 0xc2, 0, 0, 0x0e}, layers.EthernetTypeLinkLayerDiscovery, gopacket.Payload(lldp)),
		append(append(append(net.HardwareAddr{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}, from...), 0, byte(len(cdp))), cdp...),
	}
}

// addRange assigns an attached range to the eye, and sends it the config. Its sweeps are a
// minute apart, which is the shortest there is.
func (l *lab) addRange(id, cidr, iface string) {
	l.t.Helper()
	l.Tx(l.t, func(tx pgx.Tx) error {
		if _, err := tx.Exec(l.t.Context(), `
			INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, sweep_every, arp_refresh_every)
			VALUES ('acme', $1, 'hq', 'home', $2, 'attached', $3, $4, '1 minute', '1 minute')`, id, l.id, cidr, iface); err != nil {
			return err
		}
		_, err := l.Configs.Write(l.t.Context(), tx, "acme", l.id, 0)
		return err
	})
}

// process is the real program.
type process struct {
	t    testing.TB
	cmd  *exec.Cmd
	log  *bytes.Buffer
	done chan struct{} // closes when it has ended
	mu   sync.Mutex
}

// Write takes in what it logs.
func (p *process) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.log.Write(b)
}

func (p *process) text() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.log.String()
}

// waitForRuns waits until so many runs of a method are over, and what they found is stored. It
// goes by the log, because nothing else says so while the bus is away.
func (p *process) waitForRuns(method string, n int) {
	p.t.Helper()
	eventually(p.t, long, fmt.Sprintf("%d runs of %s are over", n, method), func() bool {
		return strings.Count(p.text(), `"msg":"a run is over","method":"`+method+`"`) >= n
	})
}

// waitForStoredRuns is the same for runs whose results are in the outbox, so that they outlast the eye.
func (p *process) waitForStoredRuns(method string, n int) {
	p.t.Helper()
	eventually(p.t, long, fmt.Sprintf("what %d runs of %s have found is in the outbox", n, method), func() bool {
		stored := 0
		for line := range strings.Lines(p.text()) {
			if strings.Contains(line, `"msg":"what was collected is in the outbox"`) {
				stored += strings.Count(line, `"`+method+`"`)
			}
		}
		return stored >= n
	})
}

func (l *lab) command(args ...string) *exec.Cmd {
	l.t.Helper()
	exe, err := os.Executable()
	if err != nil {
		l.t.Fatal(err)
	}
	cmd := exec.CommandContext(context.Background(), exe, args...)
	cmd.Env = append(os.Environ(), asEye+"=1", "PANOPTES_STATE_DIR="+l.stateDir, "PANOPTES_HOSTGUARD_STATUS_DIR="+l.guardDir,
		"PANOPTES_LOG_LEVEL=debug")
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return cmd
}

// say runs a command to its end.
func (l *lab) say(args ...string) (code int, out string) {
	l.t.Helper()
	b, err := l.command(args...).CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		l.t.Fatal(err)
	}
	if exit != nil {
		code = exit.ExitCode()
	}
	return code, string(b)
}

var enrolledAs = regexp.MustCompile(`enrolled as eye ([A-Za-z0-9_-]+), at site hq`)

// enroll makes a token, and enrolls the eye with it.
func (l *lab) enroll(r server.TokenRequest, more ...string) {
	l.t.Helper()
	code, out := l.say(append([]string{"enroll", "--server", l.URL, "--token", l.Token(l.t, r).Text(), "--name", "East"}, more...)...)
	m := enrolledAs.FindStringSubmatch(out)
	if code != 0 || m == nil {
		l.t.Fatalf("enrolling: exit code %d\n%s", code, out)
	}
	l.id = m[1]
}

// start runs the eye until the test ends, or until it's stopped. env is added to its
// environment.
func (l *lab) start(env ...string) *process {
	l.t.Helper()
	p := &process{t: l.t, cmd: l.command("run"), log: &bytes.Buffer{}, done: make(chan struct{})}
	p.cmd.Stdout, p.cmd.Stderr = p, p
	p.cmd.Env = append(p.cmd.Env, env...)
	started := make(chan error)
	go func() {
		// The eye ends together with the thread that started it, so that thread has to stay.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		err := p.cmd.Start()
		started <- err
		if err == nil {
			_ = p.cmd.Wait()
			close(p.done)
		}
	}()
	if err := <-started; err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() {
		p.kill()
		if l.t.Failed() {
			l.t.Logf("the eye's log:\n%s", p.text())
		}
	})
	return p
}

func (p *process) kill() {
	_ = p.cmd.Process.Kill()
	<-p.done
}

// stop asks it to end, and expects that it does so soon and cleanly.
func (p *process) stop() {
	p.t.Helper()
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		p.t.Fatal(err)
	}
	select {
	case <-p.done:
	case <-time.After(10 * time.Second): // when Docker kills it
		p.t.Fatal("it doesn't stop")
	}
	if code := p.cmd.ProcessState.ExitCode(); code != 0 {
		p.t.Errorf("it ended with the exit code %d", code)
	}
}

func eventually(t testing.TB, within time.Duration, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(within); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
	}
}

// inbox is everything that has come in from the eye.
type inbox struct {
	t  testing.TB
	mu sync.Mutex
	// observations are the envelopes on obs.>, without repeats.
	observations []*envelopev1.Envelope
	seen         map[string]int
	first        time.Time      // when the first of them came
	latest       *bus.Heartbeat // the last one
}

func (l *lab) listen() *inbox {
	l.t.Helper()
	in := &inbox{t: l.t, seen: map[string]int{}}
	nc := l.NATS.Admin(l.t)
	if _, err := nc.Subscribe(bus.Heartbeats, in.heartbeat); err != nil {
		l.t.Fatal(err)
	}
	if l.ingesting {
		// Nobody else can read the stream then, but anyone can listen in.
		if _, err := nc.Subscribe("obs.>", func(m *nats.Msg) { in.observation(m.Subject, m.Header, m.Data) }); err != nil {
			l.t.Fatal(err)
		}
	} else {
		l.read(nc, in)
	}
	if err := nc.Flush(); err != nil {
		l.t.Fatal(err)
	}
	return in
}

// read reads the stream of observations, and leaves everything in it. A consumer would be no
// good: what's delivered to a request that has just run out only comes again minutes later.
func (l *lab) read(nc *nats.Conn, in *inbox) {
	l.t.Helper()
	js, err := jetstream.New(nc)
	if err != nil {
		l.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var reading sync.WaitGroup
	reading.Go(func() {
		for next := uint64(1); ctx.Err() == nil; time.Sleep(50 * time.Millisecond) {
			next = readFrom(ctx, js, in, next)
		}
	})
	l.t.Cleanup(func() { cancel(); reading.Wait() })
}

// readFrom takes in the messages from a sequence number on, and returns the next one. If the
// server is down, that's the same one.
func readFrom(ctx context.Context, js jetstream.JetStream, in *inbox, next uint64) uint64 {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	stream, err := js.Stream(ctx, relay.StreamObservations)
	if err != nil {
		return next
	}
	for ; next <= stream.CachedInfo().State.LastSeq; next++ {
		m, err := stream.GetMsg(ctx, next)
		if err != nil {
			return next
		}
		in.observation(m.Subject, m.Header, m.Data)
	}
	return next
}

func (in *inbox) observation(subject string, header nats.Header, data []byte) {
	env := &envelopev1.Envelope{}
	if err := proto.Unmarshal(data, env); err != nil {
		in.t.Errorf("an observation that can't be read: %v", err)
		return
	}
	from := env.GetProducer()
	if want := fmt.Sprintf("obs.%s.%s.%s.", from.GetOrgId(), from.GetSiteId(), from.GetProducerId()); !strings.HasPrefix(subject, want) {
		in.t.Errorf("an observation from %v is on %s", from, subject)
	}
	if id := header.Get(nats.MsgIdHdr); id != env.GetMessageId() {
		in.t.Errorf("the message %s has the ID %s", env.GetMessageId(), id)
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.seen[env.GetMessageId()]++; in.seen[env.GetMessageId()] == 1 {
		in.observations = append(in.observations, env)
		if in.first.IsZero() {
			in.first = time.Now()
		}
	}
}

func (in *inbox) heartbeat(m *nats.Msg) {
	h, err := bus.OpenHeartbeat(m.Subject, m.Data)
	if err != nil {
		in.t.Errorf("a heartbeat that can't be read: %v", err)
		return
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	in.latest = h
}

// says is whether the latest heartbeat is like this.
func (in *inbox) says(match func(*eyev1.Heartbeat) bool) func() bool {
	return func() bool {
		in.mu.Lock()
		defer in.mu.Unlock()
		return in.latest != nil && match(in.latest.Heartbeat)
	}
}

func doing(a eyev1.Activity) func(*eyev1.Heartbeat) bool {
	return func(h *eyev1.Heartbeat) bool { return h.GetActivity() == a }
}

// snapshots returns those of a method that have arrived.
func (in *inbox) snapshots(m envelopev1.Method) []*envelopev1.SnapshotChunk {
	in.mu.Lock()
	defer in.mu.Unlock()
	var out []*envelopev1.SnapshotChunk
	for _, env := range in.observations {
		if s := env.GetSnapshot(); s.GetHeader().GetMethod() == m {
			out = append(out, s)
		}
	}
	return out
}

// swept is how many complete ARP sweeps of a range have arrived.
func (in *inbox) swept(rangeID string) int {
	n := 0
	for _, s := range in.snapshots(envelopev1.Method_METHOD_ARP_SWEEP) {
		if s.GetHeader().GetComplete() && s.GetHeader().GetTarget().GetRange().GetRangeId() == rangeID {
			n++
		}
	}
	return n
}
